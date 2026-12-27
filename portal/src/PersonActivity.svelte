<script lang="ts">
  // What a person did last, from the journal (ADR-0055): for the role
  // audit. Each reading is written in the journal, as on its own page.
  import { onMount } from "svelte";
  import { readJournal } from "./api";
  import type { JournalEntry, PersonItem } from "./api";
  import { aboutOf } from "./audit-log";
  import { titleOf, valueOf } from "./audit-words";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatWhen, t } from "./i18n.svelte";

  interface Props {
    person: PersonItem;
    onFailure: (e: unknown) => string | null;
  }
  let { person, onFailure }: Props = $props();

  const LAST = 12;
  let entries = $state.raw<JournalEntry[] | null>(null);
  let error = $state<string | null>(null);

  onMount(async () => {
    try {
      const { entries: read } = await readJournal({ filters: [{ on: "actor", value: person.id }] });
      entries = read.slice(0, LAST);
    } catch (e) {
      error = onFailure(e);
    }
  });
</script>

<div class="heading">
  <p class="lead">{t("people.did", { name: person.display_name })}</p>
  <div class="actions">
    <a class="button secondary" href={`#audit/${encodeURIComponent(person.name)}`}><Icon name="play" />{t("people.sessions")}</a>
    <a class="button secondary" href={`#journal/${encodeURIComponent(person.name)}`}><Icon name="list" />{t("journal.history")}</a>
  </div>
</div>
{#if error}<ErrorNote code={error} />{/if}
{#if entries === null}
  <p class="muted">{error === null ? t("app.loading") : ""}</p>
{:else if entries.length === 0}
  <p>{t("people.didNothing")}</p>
{:else}
  <ul class="card rows did">
    {#each entries as e (e.seq)}
      <li>
        <span class="muted did-when">{formatWhen(e.at)}</span>
        <span class="row-text">
          <strong>{titleOf(e.event)}</strong>
          <span class="muted">{aboutOf(e, valueOf).join(", ")}</span>
        </span>
        {#if e.outcome !== "success"}<span class="chip bad"><Icon name="alert" />{t(`journal.outcome.${e.outcome}`)}</span>{/if}
      </li>
    {/each}
  </ul>
{/if}
