<script lang="ts">
  // The activity of the journal over its period: a column per while, what
  // was refused or failed on top. Clicking or dragging chooses a moment; the
  // list of periods does the same without a pointer.
  import type { JournalSummary } from "./api";
  import { columnsOf } from "./audit-log";
  import { counted, formatWhen, t } from "./i18n.svelte";

  interface Props {
    summary: JournalSummary;
    /** A moment was chosen: Unix seconds, the end excluded. */
    onSpan: (from: number, until: number) => void;
  }
  let { summary, onSpan }: Props = $props();

  const HEIGHT = 100;
  const columns = $derived(columnsOf(summary));
  const highest = $derived(Math.max(1, ...columns.map((c) => c.success + c.refused + c.failure)));
  /** A height on the chart: what is there shows, even one among thousands. */
  const tall = (count: number) => (count === 0 ? 0 : Math.max(3, (count / highest) * (HEIGHT - 8)));
  const sum = (of: "refused" | "failure") => columns.reduce((all, c) => all + c[of], 0);

  let over = $state<number | null>(null);
  let pressed = $state<number | null>(null);
  const chosen = $derived(
    pressed === null || over === null ? null : { first: Math.min(pressed, over), last: Math.max(pressed, over) },
  );
  function placeOf(e: PointerEvent & { currentTarget: SVGSVGElement }): number {
    const box = e.currentTarget.getBoundingClientRect();
    const place = Math.floor(((e.clientX - box.left) / box.width) * columns.length);
    return Math.min(columns.length - 1, Math.max(0, place));
  }
  function choose() {
    if (chosen !== null) {
      const { start, width } = summary;
      onSpan(start + chosen.first * width, start + (chosen.last + 1) * width);
    }
    pressed = null;
  }

  const told = $derived.by(() => {
    const { first, last } = chosen ?? { first: over ?? -1, last: over ?? -1 };
    const some = columns.slice(first, last + 1);
    const start = some[0];
    if (first < 0 || start === undefined) {
      return t("journal.chartHint");
    }
    const refused = some.reduce((all, c) => all + c.refused, 0);
    const failure = some.reduce((all, c) => all + c.failure, 0);
    const total = some.reduce((all, c) => all + c.success, refused + failure);
    return t("journal.column", {
      from: formatWhen(start.at),
      until: formatWhen(start.at + some.length * summary.width),
      total: counted("journal.total", total),
      refused,
      failure,
    });
  });
  const marks = $derived([0, 1, 2, 3].map((i) => summary.start + ((columns.length * summary.width) / 3) * i));
</script>

<div class="siem-chart">
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <svg
    role="img"
    aria-label={t("journal.chart", {
      from: formatWhen(summary.start),
      until: formatWhen(summary.end),
      total: counted("journal.total", summary.total),
      refused: sum("refused"),
      failure: sum("failure"),
    })}
    viewBox={`0 0 ${columns.length} ${HEIGHT}`}
    preserveAspectRatio="none"
    onpointerdown={(e) => {
      if (e.button === 0) {
        e.currentTarget.setPointerCapture(e.pointerId);
        pressed = over = placeOf(e);
      }
    }}
    onpointermove={(e) => (over = placeOf(e))}
    onpointerup={choose}
    onpointercancel={() => (pressed = over = null)}
    onpointerleave={() => {
      if (pressed === null) {
        over = null;
      }
    }}
  >
    {#each columns as c, i (c.at)}
      {@const good = tall(c.success)}
      {@const refused = tall(c.refused)}
      {@const failed = tall(c.failure)}
      {#if chosen !== null ? i >= chosen.first && i <= chosen.last : i === over}
        <rect class="siem-over" x={i} y="0" width="1" height={HEIGHT} />
      {/if}
      <rect class="siem-success" x={i + 0.1} width="0.8" y={HEIGHT - good} height={good} />
      <rect class="siem-refused" x={i + 0.1} width="0.8" y={Math.max(0, HEIGHT - good - refused)} height={refused} />
      <rect class="siem-failure" x={i + 0.1} width="0.8" y={Math.max(0, HEIGHT - good - refused - failed)} height={failed} />
    {/each}
  </svg>
  <div class="siem-marks" aria-hidden="true">
    {#each marks as at, i (i)}<span>{formatWhen(at)}</span>{/each}
  </div>
  <p class="siem-told" aria-hidden="true">
    <span>{told}</span>
    <span class="siem-legend">
      {#each ["success", "refused", "failure"] as const as outcome (outcome)}
        <span><i class={`siem-dot siem-${outcome}`}></i>{t(`journal.outcome.${outcome}`)}</span>
      {/each}
    </span>
  </p>
</div>
