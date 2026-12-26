<script lang="ts">
  // The journal (ADR-0055), for the role audit: what was done, by whom, on
  // what. The core records each reading: nothing is asked while typing.
  import { onMount, tick, untrack } from "svelte";
  import { readJournal } from "./api";
  import type { JournalAnswer, JournalEntry, JournalField, JournalRequest } from "./api";
  import { PERIODS, TOPICS, aboutOf, askedBy, byDay, detailsOf, onServer, readingOf, secondsOf } from "./audit-log";
  import type { JournalForm } from "./audit-log";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatDate, formatDuration, formatTime, formatWhen, hasText, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { reversed } from "./search";

  interface Props {
    /** The text to look for first: a person, a destination. */
    about: string;
    onFailure: (e: unknown) => string | null;
  }
  let { about, onFailure }: Props = $props();

  let form = $state<JournalForm>({ topic: "changes", query: untrack(() => about), period: "all", from: "", until: "" });
  let entries = $state.raw<JournalEntry[] | null>(null);
  let last = $state.raw<JournalAnswer | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);
  /** What was asked, for the next page. */
  let asked: JournalRequest = {};
  let turn = 0;

  async function load(request: JournalRequest, more: boolean) {
    turn += 1;
    const mine = turn;
    busy = true;
    error = null;
    try {
      const answer = await readJournal(request);
      if (mine !== turn) {
        return;
      }
      const known = more ? (entries ?? []) : [];
      entries = [...known, ...answer.entries];
      last = answer;
      const first = answer.entries[0];
      if (more && first !== undefined) {
        await tick();
        document.querySelector<HTMLElement>(`#entree-${first.seq} summary`)?.focus();
      }
    } catch (e) {
      if (mine === turn) {
        error = onFailure(e);
      }
    } finally {
      if (mine === turn) {
        busy = false;
      }
    }
  }
  function search() {
    if (!reversed(form)) {
      asked = askedBy(form, new Date());
      void load(asked, false);
    }
  }
  const further = () => void load({ ...asked, ...(last?.next === undefined ? {} : { before: last.next }) }, true);
  onMount(search);

  const titleOf = (e: JournalEntry) => (hasText(`event.${e.event}`) ? t(`event.${e.event}` as Key) : e.event);
  function actorOf(e: JournalEntry): string {
    const { kind, name, id } = e.actor;
    if (kind === "core") {
      return "Ostena";
    }
    if (kind === "agent") {
      return t("journal.gateway", { name: name ?? id ?? "" });
    }
    const account = kind === "admin" ? onServer(name ?? id ?? "") : undefined;
    return account === undefined ? (name ?? id ?? t("journal.erased")) : t("journal.server", { name: account });
  }
  const labelOf = (f: JournalField) => (hasText(`field.${f.name}`) ? t(`field.${f.name}` as Key) : f.name);
  function valueOf(f: JournalField): string {
    const { value } = f;
    if (value === undefined) {
      return t("journal.erased");
    }
    switch (readingOf(f)) {
      case "time":
        return formatWhen(secondsOf(value));
      case "duration":
        return formatDuration(Number(value));
      case "yesno":
        return t(value === "true" ? "journal.yes" : "journal.no");
      case "code":
        return hasText(`refusal.${value}`) ? `${refusalMessage(value)} (${value})` : value;
      case "word":
        return value
          .split(/[ ,]+/)
          .map((w) => (hasText(`${f.name.replace(/s$/, "")}.${w}`) ? t(`${f.name.replace(/s$/, "")}.${w}` as Key) : w))
          .join(", ");
      case "text":
        return value;
    }
  }
</script>

<section class="stack journal" aria-labelledby="titre-journal">
  <h1 id="titre-journal" tabindex="-1">{t("title.journal")}</h1>
  <p class="lead">{t("journal.lead")}</p>
  <form
    class="card journal-search"
    role="search"
    onsubmit={(e) => {
      e.preventDefault();
      search();
    }}
  >
    <div class="journal-filters">
      <div class="field">
        <label for="journal-texte">{t("journal.query")}</label>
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
      <div class="field">
        <label for="journal-theme">{t("journal.topic")}</label>
        <select id="journal-theme" bind:value={form.topic} onchange={search}>
          <option value="changes">{t("journal.topic.changes")}</option>
          {#each TOPICS as topic (topic)}<option value={topic}>{t(`journal.topic.${topic}` as Key)}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="journal-periode">{t("journal.period")}</label>
        <select
          id="journal-periode"
          bind:value={form.period}
          onchange={() => {
            if (form.period !== "days") {
              search();
            }
          }}
        >
          {#each PERIODS as p (p)}<option value={p}>{t(`journal.period.${p}` as Key)}</option>{/each}
        </select>
      </div>
      {#if form.period === "days"}
        <div class="field">
          <label for="journal-du">{t("journal.from")}</label>
          <input id="journal-du" type="date" bind:value={form.from} />
        </div>
        <div class="field">
          <label for="journal-au">{t("journal.until")}</label>
          <input id="journal-au" type="date" bind:value={form.until} />
        </div>
      {/if}
    </div>
    {#if form.period === "days" && reversed(form)}<p class="error" role="alert">{t("journal.reversed")}</p>{/if}
    <div class="actions">
      <button type="submit" disabled={busy || (form.period === "days" && reversed(form))}><Icon name="search" />{t("journal.search")}</button>
    </div>
  </form>
  {#if error}<ErrorNote code={error} />{/if}
  <p class="visually-hidden" role="status">
    {busy ? t("app.loading") : entries === null ? "" : t("journal.shown", { count: entries.length })}
  </p>
  {#if entries === null}
    {#if busy}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    {#each byDay(entries) as day (day.day)}
      <section aria-labelledby={`jour-${day.at}`}>
        <h2 id={`jour-${day.at}`} class="journal-day">{formatDate(day.at)}</h2>
        <ul class="journal-entries">
          {#each day.entries as e (e.seq)}
            <li id={`entree-${e.seq}`}>
              <details>
                <summary>
                  <time class="muted" datetime={new Date(e.at * 1000).toISOString()}>{formatTime(e.at)}</time>
                  <span class="row-text">
                    <strong>{titleOf(e)}</strong>
                    <span class="muted small">{[...aboutOf(e, valueOf), t("journal.by", { name: actorOf(e) })].join(" · ")}</span>
                  </span>
                  {#if e.outcome !== "success"}<span class="chip bad">{t(`journal.outcome.${e.outcome}`)}</span>{/if}
                </summary>
                <dl class="journal-fields">
                  {#each detailsOf(e) as f (f.name)}
                    <div>
                      <dt>{labelOf(f)}</dt>
                      <dd>{valueOf(f)}</dd>
                    </div>
                  {/each}
                  <div>
                    <dt>{t("journal.record")}</dt>
                    <dd class="mono">{e.seq} · {e.event}</dd>
                  </div>
                </dl>
              </details>
            </li>
          {/each}
        </ul>
      </section>
    {/each}
    {#if entries.length === 0 && last?.next === undefined && !busy}
      <p class="card soft">{t(form.topic === "changes" && form.query === "" && form.period === "all" ? "journal.noChange" : "journal.none")}</p>
    {/if}
    {#if last?.next !== undefined}
      <div class="actions">
        <button type="button" class="secondary" disabled={busy} onclick={further}>{t("journal.further")}</button>
        {#if last.reached !== undefined}<span class="muted small">{t("journal.reached", { when: formatWhen(last.reached) })}</span>{/if}
      </div>
    {/if}
    <p class="hint">{t("journal.proof")} <code translate="no">ostena core audit export</code></p>
  {/if}
</section>
