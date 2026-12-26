<script lang="ts">
  // What the entries of the journal have in common, counted: a click keeps
  // a value, the button beside it excludes it.
  import type { JournalFacet, JournalSummary } from "./api";
  import { FACETS } from "./audit-log";
  import type { Filter } from "./audit-log";
  import { nameOf, numberOf } from "./audit-words";
  import Icon from "./Icon.svelte";
  import { counted, t } from "./i18n.svelte";

  interface Props {
    summary: JournalSummary;
    filters: readonly Filter[];
    onFilter: (filter: Filter) => void;
  }
  let { summary, filters, onFilter }: Props = $props();

  /** Values shown at first, of each facet. */
  const FEW = 8;
  let whole = $state<Partial<Record<JournalFacet, boolean>>>({});

  const isOn = (on: JournalFacet, value: string) => filters.some((f) => f.on === on && f.value === value && !f.not);
  const shown = $derived(
    FACETS.flatMap((on) => summary.facets.filter((f) => f.on === on && f.values.length > 0)).map((facet) => ({
      ...facet,
      highest: Math.max(...facet.values.map((v) => v.count)),
    })),
  );
</script>

{#each shown as facet (facet.on)}
  {@const more = facet.values.length - FEW}
  <section aria-labelledby={`facette-${facet.on}`}>
    <h2 id={`facette-${facet.on}`}>{t(`journal.facet.${facet.on}`)}</h2>
    <ul>
      {#each facet.values.filter((one, i) => i < FEW || whole[facet.on] || isOn(facet.on, one.value)) as one (one.value)}
        {@const name = nameOf(facet.on, one)}
        {@const filter = { on: facet.on, value: one.value, ...(one.label === undefined ? {} : { label: one.label }) }}
        <li>
          <button type="button" class="siem-value" aria-pressed={isOn(facet.on, one.value)} title={name} onclick={() => onFilter(filter)}>
            <span>{name}</span>
            <span class="siem-count">{numberOf(one.count)}</span>
            <svg viewBox="0 0 100 1" preserveAspectRatio="none" aria-hidden="true">
              <rect class={facet.on === "outcome" ? `siem-${one.value}` : "siem-bar"} width={Math.max(2, (one.count / facet.highest) * 100)} height="1" />
            </svg>
          </button>
          <button
            type="button"
            class="siem-not"
            aria-label={t("journal.exclude", { name })}
            title={t("journal.exclude", { name })}
            onclick={() => onFilter({ ...filter, not: true })}
          >
            <Icon name="minus" />
          </button>
        </li>
      {/each}
    </ul>
    {#if more > 0}
      <button type="button" class="siem-more" aria-expanded={whole[facet.on] === true} onclick={() => (whole[facet.on] = !whole[facet.on])}>
        {whole[facet.on] ? t("journal.fewer") : counted("journal.more", more)}
      </button>
    {/if}
    {#if (more <= 0 || whole[facet.on]) && facet.others !== undefined}<p class="muted small">{counted("journal.others", facet.others)}</p>{/if}
  </section>
{/each}
