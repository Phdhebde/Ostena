<script lang="ts">
  // The search in what the finished sessions showed (ADR-0046): one's own,
  // or those of everyone for the role audit, with a reason. The core judges
  // the words, records the search without them, and answers with excerpts;
  // each opens the replay at its moment.
  import { tick } from "svelte";
  import { searchHistory } from "./api";
  import type { SearchAnswer, SearchHit } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import JournalView from "./JournalView.svelte";
  import { MAX_QUERY, MAX_REASON, MIN_REASON, complete, replayFrom, requestOf, reversed } from "./search";
  import type { SearchForm } from "./search";
  import ReplayView from "./ReplayView.svelte";
  import { inTab, nameOf, techOf } from "./targets";
  import TranscriptView from "./TranscriptView.svelte";

  interface Props {
    /** The user has the role audit; `me` is their user name. */
    audit: boolean;
    me: string;
    onFailure: (e: unknown) => string | null;
  }
  let { audit, me, onFailure }: Props = $props();

  let form = $state<SearchForm>({ query: "", everyone: false, reason: "", filter: "", from: "", until: "" });
  let answer = $state<SearchAnswer | null>(null);
  /** The reason given with the answer shown: the one of its replays. */
  let given = $state<string | undefined>(undefined);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let replaying = $state<{ hit: SearchHit; index: number } | null>(null);

  const reasonLength = $derived([...form.reason.trim()].length);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (busy || !complete(form)) {
      return;
    }
    busy = true;
    error = null;
    answer = null;
    const request = requestOf(form);
    try {
      answer = await searchHistory(request);
      given = request.reason;
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  async function leaveReplay() {
    const index = replaying?.index;
    replaying = null;
    await tick();
    document.getElementById(`moment-${index}`)?.focus();
  }

  /** The reason of a replay: for the session of another user only. */
  const reasonOf = (hit: SearchHit) =>
    hit.session.user !== undefined && hit.session.user !== me ? given : undefined;
</script>

{#if replaying !== null && inTab(replaying.hit.session)}
  <JournalView
    session={replaying.hit.session}
    reason={reasonOf(replaying.hit)}
    at={replaying.hit.at}
    onLeave={leaveReplay}
    {onFailure}
  />
{:else}
  {#if replaying !== null && replaying.hit.session.isolated === true}
    <ReplayView
      session={replaying.hit.session}
      reason={reasonOf(replaying.hit)}
      from={replayFrom(replaying.hit.offset_ms)}
      onLeave={leaveReplay}
      {onFailure}
    />
  {:else if replaying !== null}
    <TranscriptView
      session={replaying.hit.session}
      reason={reasonOf(replaying.hit)}
      from={replayFrom(replaying.hit.offset_ms)}
      onLeave={leaveReplay}
      {onFailure}
    />
  {/if}
  <a class="back" href="#sessions"><Icon name="back" />{t("title.sessions")}</a>
  <h1 id="titre-search" tabindex="-1">{t("search.title")}</h1>
  <p class="lead">{t("search.intro")}</p>
  <form class="card history-search" role="search" onsubmit={submit}>
    <div class="field">
      <label for="recherche-mots">{t("search.query")}</label>
      <input
        id="recherche-mots"
        type="search"
        maxlength={MAX_QUERY}
        autocomplete="off"
        spellcheck="false"
        required
        aria-describedby="recherche-aide"
        bind:value={form.query}
      />
      <p id="recherche-aide" class="hint">{t("search.queryHelp")}</p>
    </div>
    {#if audit}
      <label class="switch">
        <span>{t("search.everyone")}</span>
        <input type="checkbox" bind:checked={form.everyone} />
      </label>
      {#if form.everyone}
        <div class="field">
          <label for="recherche-raison">{t("audit.reason")}</label>
          <textarea
            id="recherche-raison"
            rows="2"
            maxlength={MAX_REASON}
            required
            aria-describedby="recherche-raison-aide"
            bind:value={form.reason}
          ></textarea>
          <p id="recherche-raison-aide" class="hint">
            {t("search.reasonIntro")}
            {t("audit.reasonHelp", { count: reasonLength, min: MIN_REASON, max: MAX_REASON })}
          </p>
        </div>
      {/if}
    {/if}
    <div class="history-bounds">
      <div class="field">
        <label for="recherche-cible">{t(form.everyone ? "audit.filter" : "search.filterMine")}</label>
        <input id="recherche-cible" type="text" maxlength="64" autocomplete="off" bind:value={form.filter} />
      </div>
      <div class="field">
        <label for="recherche-du">{t("search.from")}</label>
        <input id="recherche-du" type="date" bind:value={form.from} />
      </div>
      <div class="field">
        <label for="recherche-au">{t("search.until")}</label>
        <input id="recherche-au" type="date" bind:value={form.until} />
      </div>
    </div>
    {#if reversed(form)}<p class="error" role="alert">{t("search.period")}</p>{/if}
    <button type="submit" disabled={busy || !complete(form)}>{t("search.submit")}</button>
  </form>
  {#if error}<ErrorNote code={error} />{/if}
  <div role="status">
    {#if busy}
      <p class="muted">{t("search.running")}</p>
    {:else if answer !== null}
      <p class="lead">
        {answer.hits.length === 0 ? t("search.none") : t("search.count", { count: answer.hits.length })}
        {answer.more ? t("search.more") : ""}
      </p>
      {#if answer.pending > 0}<p>{t("search.pending", { count: answer.pending })}</p>{/if}
    {/if}
  </div>
  {#if answer !== null}
    <ul class="lines">
      {#each answer.hits as hit, i (i)}
        <li class="line">
          <div class="line-text">
            <h2 class="line-name">{nameOf(hit.session)}</h2>
            <p class="muted">
              {#if hit.session.user !== undefined}<strong>{hit.session.user}</strong>.{/if}
              {formatWhen(hit.at)}. {t(`kind.${hit.session.protocol}` as Key)}.
              <span class="mono">{techOf(hit.session)}</span>
            </p>
            <div class="excerpt mono">
              {#each hit.lines as text, n (n)}
                {#if n === hit.line}<mark>{text}</mark>{:else}<span>{text}</span>{/if}
              {/each}
            </div>
          </div>
          <button
            type="button"
            class="secondary"
            id={`moment-${i}`}
            onclick={() => (replaying = { hit, index: i })}
            aria-label={`${t(inTab(hit.session) ? "sessions.journalOf" : "sessions.replayOf", {
              name: nameOf(hit.session),
              target: techOf(hit.session),
            })}, ${formatWhen(hit.at)}`}
          >
            {t(inTab(hit.session) ? "sessions.journalAction" : "sessions.replayAction")}
          </button>
        </li>
      {/each}
    </ul>
  {/if}
  <p class="hint">{t("search.limits")}</p>
{/if}
