<script lang="ts">
  // The journal (ADR-0055), for the role audit: what was done, by whom, on
  // what, when, to search as one searches a SIEM. The core records each
  // reading: nothing is asked while typing, and following what happens is
  // recorded only when something did.
  import { onMount, tick, untrack } from "svelte";
  import { readJournal, saveFile } from "./api";
  import type { JournalAnswer, JournalEntry, JournalFacet, JournalField } from "./api";
  import { MAX_FILTERS, PERIODS, PRESETS, aboutOf, askedBy, byDay, csvOf, detailsOf, followed, presetOf, readingOf, toggled, valueFor } from "./audit-log";
  import type { Filter, JournalForm, Preset } from "./audit-log";
  import { actorOf, clockOf, labelOf, nameOf, titleOf, valueOf } from "./audit-words";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { counted, formatDate, formatWhen, lang, t } from "./i18n.svelte";
  import JournalChart from "./JournalChart.svelte";
  import JournalFacets from "./JournalFacets.svelte";
  import { reversed } from "./search";

  interface Props {
    /** The text to look for first: a person, a destination. */
    about: string;
    onFailure: (e: unknown) => string | null;
  }
  let { about, onFailure }: Props = $props();

  /** How often what happens is asked for, in milliseconds. */
  const FOLLOW = 10_000;
  /** The columns that filter when clicked. */
  const COLUMNS = ["actor", "target", "source"] as const satisfies readonly JournalFacet[];

  let form = $state<JournalForm>({
    filters: [],
    query: untrack(() => about),
    period: untrack(() => about) === "" ? "day" : "month",
    from: "",
    until: "",
    span: null,
    background: false,
  });
  let shown = $state.raw<JournalAnswer | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);
  let follow = $state(false);
  let opened = $state<number | null>(null);
  let facetsShown = $state(false);
  let told = $state("");
  let copied = $state(false);
  /** The entries that came while following, to point them out. */
  let fresh = $state.raw<ReadonlySet<number>>(new Set());
  /** What the entries shown answer, for the next page and for the rest. */
  let asked = askedBy(untrack(() => form), new Date());
  let turn = 0;

  const wrong = $derived(form.period === "days" && reversed(form));
  const preset = $derived(presetOf(form.filters));
  const entries = $derived(shown?.entries ?? []);
  const summary = $derived(shown?.summary);

  /** Runs one reading at a time: an older one is forgotten. */
  async function reading(work: (mine: () => boolean) => Promise<void>) {
    turn += 1;
    const own = turn;
    const mine = () => own === turn;
    busy = true;
    error = null;
    try {
      await work(mine);
    } catch (e) {
      if (mine()) {
        error = onFailure(e);
        follow = false;
      }
    } finally {
      if (mine()) {
        busy = false;
      }
    }
  }
  function search() {
    if (wrong) {
      return;
    }
    asked = askedBy(form, new Date());
    void reading(async (mine) => {
      const answer = await readJournal({ ...asked, summary: true });
      if (mine()) {
        shown = answer;
        opened = null;
        fresh = new Set();
        told = counted("journal.total", answer.summary?.total ?? answer.entries.length);
      }
    });
  }
  const further = () =>
    void reading(async (mine) => {
      if (shown?.next === undefined) {
        return;
      }
      const answer = await readJournal({ ...asked, before: shown.next });
      if (!mine() || shown === null) {
        return;
      }
      const { next: _next, reached: _reached, ...kept } = shown;
      shown = {
        ...kept,
        entries: [...shown.entries, ...answer.entries],
        ...(answer.next === undefined ? {} : { next: answer.next }),
        ...(answer.reached === undefined ? {} : { reached: answer.reached }),
      };
      const first = answer.entries[0];
      if (first !== undefined) {
        await tick();
        document.getElementById(`entree-${first.seq}`)?.focus();
      }
    });
  const later = () =>
    void reading(async (mine) => {
      if (shown === null) {
        return;
      }
      const { from: _from, until: _until, ...rest } = asked;
      const since = await readJournal({ ...rest, after: shown.tip });
      if (!mine() || shown === null) {
        return;
      }
      const all = followed(shown, since);
      if (all === null) {
        search();
        return;
      }
      shown = all;
      if (since.entries.length > 0) {
        fresh = new Set(since.entries.map((e) => e.seq));
        told = counted("journal.fresh", since.entries.length);
      }
    });
  onMount(() => {
    search();
    const timer = window.setInterval(() => {
      if (follow && !busy && !document.hidden) {
        later();
      }
    }, FOLLOW);
    return () => window.clearInterval(timer);
  });

  /** Changes what is looked for, and looks. */
  function set(change: Partial<JournalForm>) {
    Object.assign(form, change);
    // A period that ended has nothing to follow.
    if (form.period === "span" || form.period === "days") {
      follow = false;
    }
    search();
  }
  function filterBy(filter: Filter | undefined) {
    if (filter === undefined) {
      return;
    }
    const filters = toggled(form.filters, filter);
    if (filters.length > MAX_FILTERS) {
      told = t("journal.full");
      return;
    }
    set({ filters });
  }
  const spanOf = (from: number, until: number): Partial<JournalForm> => ({ period: "span", span: { from, until } });
  function toggleFollow() {
    follow = !follow;
    if (follow) {
      set(form.period === "span" || form.period === "days" ? { period: "day" } : {});
    }
  }

  const cellOf = (e: JournalEntry, on: (typeof COLUMNS)[number]) => (on === "actor" ? actorOf(e) : (e[on] ?? ""));
  /** What the title does not say, without the columns beside. */
  const restOf = (e: JournalEntry) =>
    aboutOf(e, valueOf)
      .filter((v) => v !== e.target)
      .map((v) => (e.target !== undefined && v.endsWith(`@${e.target}`) ? v.slice(0, -e.target.length - 1) : v));
  /** An address has its column, without its port. */
  const searchable = (f: JournalField) =>
    !f.name.endsWith("_addr") && f.value !== undefined && f.value.length <= 128 && readingOf(f) === "text";
  /** The arrows go from an entry to the next. */
  function move(e: KeyboardEvent, seq: number) {
    const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    const next = step === 0 ? undefined : entries[entries.findIndex((one) => one.seq === seq) + step];
    if (next !== undefined) {
      e.preventDefault();
      document.getElementById(`entree-${next.seq}`)?.focus();
    }
  }
  async function copy(e: JournalEntry) {
    try {
      await navigator.clipboard.writeText(JSON.stringify(e, null, 2));
      copied = true;
    } catch {
      copied = false;
    }
  }
  function exportAll() {
    const head = [t("journal.record"), t("journal.when"), t("journal.technical"), t("journal.what"), t("journal.facet.outcome")];
    const rows = entries.map((e) => [
      String(e.seq),
      new Date(e.at * 1000).toISOString(),
      e.event,
      titleOf(e.event),
      nameOf("outcome", { value: e.outcome }),
      ...COLUMNS.map((on) => cellOf(e, on)),
      detailsOf(e)
        .map((f) => `${labelOf(f)} : ${valueOf(f)}`)
        .join(" | "),
    ]);
    const table = [[...head, ...COLUMNS.map((on) => t(`journal.facet.${on}`)), t("journal.expand")], ...rows];
    const name = `ostena-journal-${new Date().toISOString().slice(0, 19).replaceAll(":", "")}.csv`;
    saveFile(name, csvOf(table, lang() === "fr" ? ";" : ","), "text/csv;charset=utf-8");
  }
</script>

<section class="siem" aria-labelledby="titre-journal">
  <header class="siem-head">
    <h1 id="titre-journal" tabindex="-1">{t("title.journal")}</h1>
    <div class="actions">
      <button type="button" class="secondary compact" class:siem-live={follow} aria-pressed={follow} onclick={toggleFollow}>
        <Icon name={follow ? "pause" : "play"} />{t(follow ? "journal.following" : "journal.follow")}
      </button>
      <button type="button" class="secondary compact" disabled={busy || wrong} onclick={search}>{t("journal.refresh")}</button>
      <button type="button" class="secondary compact" disabled={entries.length === 0} onclick={exportAll}>
        <Icon name="down" />{t("journal.export")}
      </button>
    </div>
  </header>
  <p class="muted">{t("journal.lead")}</p>

  <form
    class="siem-bar"
    role="search"
    onsubmit={(e) => {
      e.preventDefault();
      search();
    }}
  >
    <div class="siem-query">
      <Icon name="search" />
      <label class="visually-hidden" for="journal-texte">{t("journal.query")}</label>
      <input
        id="journal-texte"
        type="search"
        maxlength="128"
        autocomplete="off"
        spellcheck="false"
        placeholder={t("journal.queryHint")}
        bind:value={form.query}
      />
    </div>
    <label class="visually-hidden" for="journal-periode">{t("journal.period")}</label>
    <select
      id="journal-periode"
      bind:value={form.period}
      onchange={() => {
        if (form.period !== "days") {
          set({ span: null });
        } else {
          follow = false;
        }
      }}
    >
      {#each PERIODS as p (p)}<option value={p}>{t(`journal.period.${p}` as "journal.period.day")}</option>{/each}
      {#if form.span !== null}<option value="span">{t("journal.period.span")}</option>{/if}
    </select>
    {#if form.period === "days"}
      <label for="journal-du">{t("journal.from")}</label>
      <input id="journal-du" type="date" bind:value={form.from} />
      <label for="journal-au">{t("journal.until")}</label>
      <input id="journal-au" type="date" bind:value={form.until} />
    {/if}
    <button type="submit" class="compact" disabled={busy || wrong}>{t("journal.query")}</button>
  </form>
  {#if wrong}<p class="error" role="alert">{t("journal.reversed")}</p>{/if}

  <div class="siem-presets" role="group" aria-label={t("journal.preset")}>
    {#each Object.keys(PRESETS) as Preset[] as name (name)}
      <button type="button" aria-pressed={preset === name} onclick={() => set({ filters: [...PRESETS[name]] })}>{t(`journal.preset.${name}`)}</button>
    {/each}
    <label class="siem-background">
      <input type="checkbox" checked={form.background} onchange={(e) => set({ background: e.currentTarget.checked })} />
      {t("journal.background")}
    </label>
  </div>

  {#if (form.filters.length > 0 && preset === undefined) || form.span !== null}
    <ul class="siem-filters" aria-label={t("journal.active")}>
      {#if form.span !== null}
        {@const span = `${formatWhen(form.span.from)} – ${formatWhen(form.span.until)}`}
        <li>
          <button type="button" aria-label={t("journal.drop", { name: span })} onclick={() => set({ period: "day", span: null })}>
            {span}<Icon name="close" />
          </button>
        </li>
      {/if}
      {#each preset === undefined ? form.filters : [] as f (`${f.on} ${f.value}`)}
        {@const facet = t(`journal.facet.${f.on}`)}
        {@const name = f.not ? t("journal.isNot", { name: nameOf(f.on, f) }) : nameOf(f.on, f)}
        <li>
          <button type="button" class:siem-out={f.not} aria-label={t("journal.drop", { name: `${facet} ${name}` })} onclick={() => filterBy(f)}>
            <span class="muted">{facet}</span>
            {name}<Icon name="close" />
          </button>
        </li>
      {/each}
      <li><button type="button" class="siem-clear" onclick={() => set({ filters: [], ...(form.span === null ? {} : { period: "day", span: null }) })}>{t("journal.clear")}</button></li>
    </ul>
  {/if}

  {#if error}<ErrorNote code={error} />{/if}
  <p class="visually-hidden" role="status">{busy && shown === null ? t("app.loading") : told}</p>

  {#if summary !== undefined && shown !== null}
    <p class="siem-total" aria-hidden="true"><strong>{counted("journal.total", summary.total)}</strong></p>
    {#if !summary.complete && shown.reached !== undefined}
      <p class="hint">{t("journal.partial", { when: formatWhen(summary.start) })}</p>
    {/if}
    {#if summary.total > 0}<JournalChart {summary} onSpan={(from, until) => set(spanOf(from, until))} />{/if}
    <div class="siem-body">
      <button type="button" class="secondary compact siem-open-facets" aria-expanded={facetsShown} aria-controls="journal-facettes" onclick={() => (facetsShown = !facetsShown)}>
        {t("journal.filters")}
      </button>
      <aside id="journal-facettes" class="siem-facets" class:siem-shown={facetsShown} aria-label={t("journal.filters")}>
        <JournalFacets {summary} filters={form.filters} onFilter={filterBy} />
      </aside>
      <div class="siem-list" aria-busy={busy}>
        {#if entries.length === 0 && shown.next === undefined}
          <div class="card soft stack">
            <p>{t("journal.none")}</p>
            {#if form.period !== "month" && form.period !== "all"}
              <div class="actions"><button type="button" class="secondary" onclick={() => set({ period: "month", span: null })}>{t("journal.widen")}</button></div>
            {/if}
          </div>
        {:else}
          <table class="siem-table">
            <caption class="visually-hidden">{t("title.journal")}</caption>
            <thead>
              <tr>
                <th scope="col" class="siem-time">{t("journal.when")}</th>
                <th scope="col">{t("journal.what")}</th>
                {#each COLUMNS as on (on)}<th scope="col" class={`siem-${on}`}>{t(`journal.facet.${on}`)}</th>{/each}
              </tr>
            </thead>
            {#each byDay(entries) as day (day.day)}
              <tbody>
                <tr class="siem-day"><th colspan="5" scope="rowgroup">{formatDate(day.at)}</th></tr>
                {#each day.entries as e (e.seq)}
                  {@const open = opened === e.seq}
                  {@const rest = restOf(e)}
                  <tr class={`siem-row is-${e.outcome}`} class:siem-fresh={fresh.has(e.seq)} class:siem-opened={open}>
                    <td class="siem-time"><time datetime={new Date(e.at * 1000).toISOString()}>{clockOf(e.at)}</time></td>
                    <td class="siem-what">
                      <button
                        id={`entree-${e.seq}`}
                        type="button"
                        class="siem-open"
                        aria-expanded={open}
                        onkeydown={(k) => move(k, e.seq)}
                        onclick={() => {
                          opened = open ? null : e.seq;
                          copied = false;
                        }}>{titleOf(e.event)}</button
                      >
                      {#if e.outcome !== "success"}<span class={`siem-tag is-${e.outcome}`}>{t(`journal.outcome.${e.outcome}`)}</span>{/if}
                      {#if rest.length > 0}<span class="siem-rest">{rest.join(" · ")}</span>{/if}
                      <span class="siem-under">{[actorOf(e), e.target].filter(Boolean).join(" · ")}</span>
                    </td>
                    {#each COLUMNS as on (on)}
                      {@const value = valueFor(e, on)}
                      {@const name = cellOf(e, on)}
                      <td class={`siem-${on}`}>
                        {#if value !== undefined}
                          <button type="button" class="siem-cell" aria-label={t("journal.only", { name })} title={name} onclick={() => filterBy({ ...value })}>{name}</button>
                        {:else}{name}{/if}
                      </td>
                    {/each}
                  </tr>
                  {#if open}
                    <tr class="siem-detail">
                      <td colspan="5">
                        <dl>
                          {#each detailsOf(e) as f (f.name)}
                            <div>
                              <dt>{labelOf(f)}</dt>
                              <dd>
                                {#if searchable(f)}
                                  <button type="button" class="siem-cell" aria-label={t("journal.lookFor", { name: valueOf(f) })} onclick={() => set({ query: f.value ?? "" })}>{valueOf(f)}</button>
                                {:else}{valueOf(f)}{/if}
                              </dd>
                            </div>
                          {/each}
                          <div>
                            <dt>{t("journal.facet.topic")}</dt>
                            <dd>{nameOf("topic", { value: e.topic })}</dd>
                          </div>
                          <div>
                            <dt>{t("journal.record")}</dt>
                            <dd class="mono">{e.seq}</dd>
                          </div>
                          <div>
                            <dt>{t("journal.technical")}</dt>
                            <dd class="mono">{e.event}</dd>
                          </div>
                        </dl>
                        <div class="actions">
                          <button type="button" class="secondary compact" onclick={() => set({ filters: [], query: "", ...spanOf(e.at - 300, e.at + 301) })}>
                            <Icon name="clock" />{t("journal.around")}
                          </button>
                          <button type="button" class="secondary compact" onclick={() => filterBy({ on: "event", value: e.event })}>{t("journal.onlyEvent")}</button>
                          <button type="button" class="secondary compact" onclick={() => filterBy({ on: "event", value: e.event, not: true })}>{t("journal.notEvent")}</button>
                          <button type="button" class="secondary compact" onclick={() => copy(e)}><Icon name="copy" />{t("journal.copy")}</button>
                          <span role="status">{copied ? t("journal.copied") : ""}</span>
                        </div>
                      </td>
                    </tr>
                  {/if}
                {/each}
              </tbody>
            {/each}
          </table>
        {/if}
        {#if shown.next !== undefined}
          <div class="actions">
            <button type="button" class="secondary" disabled={busy} onclick={further}>{t("journal.further")}</button>
            {#if shown.reached !== undefined}<span class="muted small">{t("journal.reached", { when: formatWhen(shown.reached) })}</span>{/if}
          </div>
        {/if}
        <p class="hint">{t("journal.proof")} <code translate="no">ostena core audit export</code></p>
      </div>
    </div>
  {:else if busy}<p class="muted">{t("app.loading")}</p>{/if}
</section>
