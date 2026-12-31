<script lang="ts" module>
  import type { RightsFilter } from "./api";

  const LOOKS = ["map", "list"] as const;
  /** One end looked at: its name is on the page that led to it. */
  interface End {
    id: string;
    name: string;
  }
  /** What was looked at, kept while an access is changed; the list where
   *  the map has no room. */
  const kept: { look: (typeof LOOKS)[number]; search: string; filter: RightsFilter; from: End | null; to: End | null } = {
    look: window.matchMedia("(min-width: 64rem)").matches ? "map" : "list",
    search: "",
    filter: "all",
    from: null,
    to: null,
  };
</script>

<script lang="ts">
  // Who may go where (ADR-0052, section 5), for the role policy: the list,
  // drawn or listed, several accesses changed at once, and the pages that
  // give one, change it, or ask "may they?".
  import { onMount, tick, untrack } from "svelte";
  import AccessPanel from "./AccessPanel.svelte";
  import { may } from "./admin-nav";
  import { rights } from "./api";
  import type { GroupedMap, MapNode, RightItem, ScheduleItem, SessionInfo } from "./api";
  import { Batch } from "./batch.svelte";
  import CheckView from "./CheckView.svelte";
    import ErrorNote from "./ErrorNote.svelte";
  import GroupedMapView from "./GroupedMap.svelte";
  import ListPages from "./ListPages.svelte";
  import { Listing } from "./listing.svelte";
  import GiveView from "./GiveView.svelte";
  import Icon from "./Icon.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import RightsMap from "./RightsMap.svelte";
  import Segmented from "./Segmented.svelte";
  import { counted, formatCount, formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { FILTERS, endsSoon, pageOf, withEnd } from "./rights";
  import { accountOf, endOf, hoursOf, placeOf } from "./rights-words";

  interface Props {
    /** What follows the view in the address. */
    page: string;
    session: SessionInfo;
    /** What was just done, told once. */
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { page, session, said, onSaid, onFailure }: Props = $props();

  let asked = $derived(pageOf(page));
  const mayGive = $derived(may(session, "accesses.give"));
  const mayTake = $derived(may(session, "accesses.withdraw"));
  let schedules = $state.raw<ScheduleItem[]>([]);
  let filter = $state(kept.filter);
  let from = $state.raw(kept.from);
  let to = $state.raw(kept.to);
  /** Drawn one by one up to here; gathered beyond. */
  const DRAWN = 200;
  /** Those to draw one by one, or the map of the groups. */
  let drawn = $state.raw<RightItem[] | null>(null);
  let gathered = $state.raw<GroupedMap | null>(null);
  const ends = () => ({ filter, ...(from === null ? {} : { from: from.id }), ...(to === null ? {} : { to: to.id }) });
  const list = new Listing<RightItem>(
    async (part) => {
      if (look === "map") {
        const map = await rights.map(part.search ?? "", ends());
        const few = map.total > DRAWN ? null : (await rights.list({ search: part.search ?? "", limit: DRAWN }, ends())).rights;
        gathered = few === null ? map : null;
        drawn = few;
        // One page of them stands for all: the map has its own.
        return { items: (few ?? []).slice(0, 1), total: map.total };
      }
      const found = await rights.list(part, ends());
      return { items: found.rights, total: found.total };
    },
    (e) => onFailure(e),
  );
  const now = Math.floor(Date.now() / 1000);
  const narrowed = $derived(list.search.trim() !== "" || filter !== "all" || from !== null || to !== null);

  const DAY = 86_400;
  let look = $state(kept.look);
  /** Those chosen, on several pages; another question forgets them. */
  let chosen = $state.raw<ReadonlyMap<string, RightItem>>(new Map());
  let gathering = $state(false);
  const picked = $derived([...chosen.values()]);
  /** The core changes no rule that only takes functions away. */
  const lasting = $derived(picked.filter((r) => r.effect !== "deny_functions"));
  let action = $state<"take" | "end" | null>(null);
  let end = $state("90");
  let dialog = $state<HTMLDialogElement | null>(null);
  const batch = new Batch<RightItem>((e) => onFailure(e));
  let done = $state("");
  const told = $derived(done === "" ? said : done);

  function choose(some: readonly RightItem[], on: boolean) {
    const next = new Map(chosen);
    for (const r of some) {
      if (on) {
        next.set(r.id, r);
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
        chosen = new Map(batch.refused.map(({ item }) => [item.id, item]));
        await list.load();
        document.getElementById("rights-result")?.focus();
      },
    );
  }

  /** Every one the search finds, on every page. */
  async function chooseAll() {
    gathering = true;
    try {
      const all: RightItem[] = [];
      for (let more = true; more; ) {
        const part = await rights.list({ search: list.search, offset: all.length, limit: 200 }, ends());
        all.push(...part.rights);
        more = part.truncated;
      }
      choose(all, true);
    } catch (e) {
      list.error = onFailure(e);
    }
    gathering = false;
  }

  /** Another question: from the first page, nothing chosen. */
  function askAgain() {
    Object.assign(kept, { look, search: list.search, filter, from, to });
    chosen = new Map();
    void list.restart();
  }
  function open(side: "from" | "to", node: MapNode) {
    if (node.kind === "people") {
      filter = "single";
    } else if (node.id === undefined) {
      look = "list";
    } else if (side === "from") {
      from = { id: node.id, name: node.name };
    } else {
      to = { id: node.id, name: node.kind === "gateway" ? t("map.behind", { name: node.name }) : node.name };
    }
    askAgain();
    document.getElementById("titre-rights")?.focus();
  }

  /** The access that changes, over the list. */
  // svelte-ignore state_referenced_locally
  let editing = $state<string | null>(asked.kind === "edit" ? asked.id : null);
  /** The panel is gone: the address is the one of the list again. */
  function closePanel() {
    editing = null;
    if (asked.kind === "edit") {
      window.history.replaceState(null, "", "#rights");
    }
  }
  async function changedOne(text: string) {
    if (editing !== null && chosen.has(editing)) {
      const next = new Map(chosen);
      next.delete(editing);
      chosen = next;
    }
    closePanel();
    done = text;
    await Promise.all([
      list.load(),
      // Hours may be new.
      rights.schedules().then(
        (hours) => (schedules = hours),
        () => {},
      ),
    ]);
    document.getElementById("rights-result")?.focus();
  }

  onMount(() => {
    if (asked.kind !== "list" && asked.kind !== "edit") {
      return;
    }
    rights.schedules().then(
      (hours) => (schedules = hours),
      (e: unknown) => (list.error = onFailure(e)),
    );
    const first = untrack(() => asked);
    if (first.kind === "list" && first.filter !== undefined) {
      filter = first.filter;
      from = null;
      to = null;
    } else {
      list.search = kept.search;
    }
    void list.load();
    return () => {
      kept.search = list.search;
      list.stop();
      // Told once: gone with the list.
      onSaid("");
    };
  });
</script>

{#if asked.kind === "new" && mayGive}
  <GiveView {asked} {session} {onFailure} />
{:else if asked.kind === "check"}
  <CheckView {asked} {session} {onFailure} />
{:else}
  <section class="stack" aria-labelledby="titre-rights">
    <div class="heading">
      <h1 id="titre-rights" tabindex="-1">{t("title.rights")}</h1>
      <div class="actions">
        <a class="button secondary" href="#rights/check">{t("rights.check")}</a>
        {#if mayGive}<a class="button" href="#rights/new"><Icon name="plus" />{t("give.title")}</a>{/if}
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
      <input id="rights-search" type="search" maxlength="64" placeholder={t("rights.searchHint")} bind:value={list.search} oninput={() => {
          chosen = new Map();
          list.typed();
        }} />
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
          {#if picked.length < list.total && (list.items ?? []).every((r) => chosen.has(r.id))}
            <button type="button" class="picked-all" disabled={gathering} onclick={() => void chooseAll()}
              >{t("people.many.all", { total: formatCount(list.total) })}</button
            >
          {/if}
          {#if mayGive}<button type="button" onclick={() => void ask("end")}><Icon name="clock" />{t("rights.many.end")}</button>{/if}
          {#if mayTake}<button type="button" onclick={() => void ask("take")}><Icon name="minus" />{t("admin.remove")}</button>{/if}
          <button type="button" class="round" aria-label={t("people.many.none")} onclick={() => (chosen = new Map())}><Icon name="close" /></button>
        </div>
      {:else}
        <div class="actions">
          <Segmented
            legend={t("people.show")}
            name="rights-filter"
            value={filter}
            options={FILTERS.map((f) => ({ value: f, label: t(`rights.filter.${f}` as Key) }))}
            onChange={(f) => {
              filter = f;
              askAgain();
            }}
          />
          {#if may(session, "reviews.launch")}<a href="#suspended">{t("title.suspended")}</a>{/if}
        </div>
        <Segmented
          legend={t("map.look")}
          name="rights-look"
          value={look}
          options={LOOKS.map((l) => ({ value: l, label: t(`map.look.${l}`) }))}
          onChange={(l) => {
            look = l;
            askAgain();
          }}
        />
      {/if}
    </div>
    {#if from !== null || to !== null}
      <ul class="narrowed" aria-label={t("rights.narrowed")}>
        {#each [["from", from], ["to", to]] as const as [side, end] (side)}
          {#if end !== null}
            <li>
              <button
                type="button"
                class="chip-button"
                aria-label={t("rights.widen", { name: end.name })}
                onclick={() => {
                  if (side === "from") {
                    from = null;
                  } else {
                    to = null;
                  }
                  askAgain();
                }}>{end.name}<Icon name="close" /></button
              >
            </li>
          {/if}
        {/each}
      </ul>
    {/if}
    {#if list.error}<ErrorNote code={list.error} />{/if}
    <p class={narrowed ? "muted" : "visually-hidden"} role="status">{list.items === null ? "" : counted("rights.found", list.total)}</p>
    {#if list.items === null}
      <p class="muted">{list.error === null ? t("app.loading") : ""}</p>
    {:else if list.total === 0}
      <p class="lead">{t(narrowed ? "admin.noMatch" : "rights.none")}</p>
    {:else if look === "map"}
      {#if gathered !== null}
        <GroupedMapView map={gathered} onLook={open} />
      {:else if drawn !== null}
        <RightsMap shown={drawn} {schedules} {mayGive} onEdit={(id) => (editing = id)} />
      {/if}
    {:else}
          {@const part = list.items}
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
                      {#if r.network !== undefined}<span class="muted">{t("rights.from", { network: r.network })}</span>{/if}
                    </td>
                    <td class="wide-only">
                      {endOf(r.valid_until)}
                      {#if endsSoon(r, now)}<span class="chip wait"><Icon name="clock" />{t("rights.soon")}</span>{/if}
                    </td>
                    <td class="wide-only muted">{r.last_used_at === undefined ? t("people.never") : formatDate(r.last_used_at)}</td>
                    <td class="last">
                      {#if mayGive}
                        <button type="button" class="secondary" aria-haspopup="dialog" aria-label={t("rights.editLabel", what)} onclick={() => (editing = r.id)}
                          >{t("rights.edit")}</button
                        >
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
      <ListPages {list} label={t("rights.pages")} />
    {/if}
  </section>
{/if}

{#if batch.pending}
  <ReauthDialog {session} onDone={() => batch.confirmed()} onCancel={() => batch.stop()} {onFailure} />
{/if}

{#if editing !== null && mayGive}
  <AccessPanel id={editing} {session} onClose={closePanel} onChanged={(text) => void changedOne(text)} {onFailure} />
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
