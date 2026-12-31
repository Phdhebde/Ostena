<script lang="ts">
  // Who goes where, drawn (ADR-0056, section 9): people and groups on the
  // left, destinations on the right, a line for each access. One of them is
  // looked at; its accesses are listed below, with what to do about them.
  // The lines say nothing that the list does not say in words.
  import type { RightItem, ScheduleItem } from "./api";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { counted, t } from "./i18n.svelte";
  import { initialsOf } from "./people";
  import Paged from "./Paged.svelte";
  import { pagesIn } from "./pages";
  import { mapOf, subjectsOf } from "./rights";
  import { accountOf, endOf, hoursOf, placeOf } from "./rights-words";

  interface Props {
    shown: readonly RightItem[];
    schedules: readonly ScheduleItem[];
    mayGive: boolean;
    onEdit: (id: string) => void;
  }
  let { shown, schedules, mayGive, onEdit }: Props = $props();

  /** Rows of each column: what fits on a screen. */
  const ROWS = 8;
  /** The height of a row, in the units of the drawing. */
  const ROW = 76;
  let wanted = $state(1);
  let looked = $state<string | null>(null);

  const subjects = $derived(subjectsOf(shown));
  const pages = $derived(pagesIn(subjects.length, ROWS));
  const page = $derived(Math.min(wanted, pages));
  const left = $derived(subjects.slice((page - 1) * ROWS, page * ROWS));
  const one = $derived(left.find((s) => s.id === looked) ?? left[0]);
  const at = $derived(left.findIndex((s) => s.id === one?.id));
  // The destinations of the one looked at come first when room is short.
  const own = $derived(shown.filter((r) => r.subject.id === one?.id));
  const map = $derived.by(() => {
    const everyone = mapOf(shown, left, ROWS);
    const missing = own.some((r) => !everyone.targets.some((x) => x.id === r.target.id));
    return missing ? mapOf([...own, ...shown.filter((r) => everyone.targets.some((x) => x.id === r.target.id))], left, ROWS) : everyone;
  });
  const height = $derived(Math.max(left.length, map.targets.length) * ROW);
  const middle = (row: number) => row * ROW + ROW / 2;
  const lineOf = (from: number, to: number) => `M0 ${middle(from)} C50 ${middle(from)} 50 ${middle(to)} 100 ${middle(to)}`;
  const reached = $derived(new Set(map.links.filter((l) => l.from === at).map((l) => l.to)));

  const iconOf = (protocol: string | undefined, group: boolean): IconName =>
    group ? "server" : protocol === "ssh" ? "terminal" : protocol === "web" ? "globe" : "screen";
</script>

<div class="card map">
  <div class="map-columns">
    <ul class="map-side" aria-label={t("give.who.title")}>
      {#each left as s, i (s.id)}
        <li>
          <button type="button" class="map-node" aria-pressed={i === at} onclick={() => (looked = s.id)}>
            <span class="face small" aria-hidden="true">
              {#if s.kind === "group"}<Icon name="users" />{:else}{initialsOf(s.name)}{/if}
            </span>
            <span class="pick-text"><strong>{s.name}</strong><span class="muted">{s.kind === "group" ? t("give.group") : s.hint}</span></span>
          </button>
        </li>
      {/each}
    </ul>
    <svg class="map-lines" viewBox={`0 0 100 ${height}`} height={height} preserveAspectRatio="none" aria-hidden="true">
      {#each map.links as l, i (i)}
        {#if l.from !== at}<path class={`${l.effect} ${l.partial ? "partial" : ""}`} d={lineOf(l.from, l.to)} />{/if}
      {/each}
      {#each map.links as l, i (`${at} ${i}`)}
        {#if l.from === at}<path class={`own ${l.effect} ${l.partial ? "partial" : ""}`} d={lineOf(l.from, l.to)} />{/if}
      {/each}
    </svg>
    <ul class="map-side" aria-label={t("give.where.title")}>
      {#each map.targets as x, i (x.id)}
        <li>
          <span class={`map-node ${reached.has(i) ? "reached" : ""}`}>
            <span class="face small thing"><Icon name={iconOf(x.protocol, x.kind === "group")} /></span>
            <span class="pick-text"><strong>{x.name}</strong><span class="muted">{x.kind === "group" ? t("give.accountGroup") : x.hint}</span></span>
          </span>
        </li>
      {/each}
    </ul>
  </div>
  <div class="map-foot">
    {#if pages > 1}
      <div class="actions">
        <button type="button" class="round" aria-label={t("pages.before")} disabled={page === 1} onclick={() => (wanted = page - 1)}
          ><Icon name="back" /></button
        >
        <span class="muted">{t("map.page", { page, pages })}</span>
        <button type="button" class="round" aria-label={t("pages.after")} disabled={page === pages} onclick={() => (wanted = page + 1)}
          ><Icon name="path" /></button
        >
      </div>
    {/if}
    <p class="muted">{t("map.legend")}</p>
    {#if map.others > 0}<p class="muted">{counted("map.others", map.others)}</p>{/if}
  </div>
</div>

{#if one !== undefined}
  <section class="card list-card" aria-labelledby="titre-regarde">
    <div class="heading map-one">
      <h2 id="titre-regarde" aria-live="polite">{t("map.opens", { name: one.name, what: counted("teams.accesses", own.length) })}</h2>
      <a class="button secondary" href={`#rights/new:${one.kind}:${one.id}`}><Icon name="plus" />{t("map.giveMore")}</a>
    </div>
    {#key one.id}
      <Paged items={own} label={t("rights.pages")}>
        {#snippet children(part)}
          <table class="list-table">
            <thead class="visually-hidden">
              <tr>
                <th scope="col">{t("people.column.where")}</th>
                <th scope="col">{t("rights.when")}</th>
                <th scope="col">{t("rights.until")}</th>
                <th scope="col">{t("rights.edit")}</th>
              </tr>
            </thead>
            <tbody>
              {#each part as r (r.id)}
                <tr>
                  <th scope="row"><strong>{placeOf(r)}</strong> <span class="muted">{accountOf(r)}</span></th>
                  <td class="wide-only">
                    {#if r.effect !== "allow"}
                      <span class="chip bad"><Icon name="close" />{t(r.effect === "deny" ? "rights.denied" : "rights.less")}</span>
                    {:else if r.on_request}
                      {t("people.onRequest")}
                    {:else}
                      {r.schedule === undefined ? t("terms.anytime") : hoursOf(r.schedule, schedules)}
                    {/if}
                    {#if r.network !== undefined}<span class="muted">{t("rights.from", { network: r.network })}</span>{/if}
                  </td>
                  <td>{endOf(r.valid_until)}</td>
                  <td class="last">
                    {#if mayGive}
                      <button
                        type="button"
                        class="secondary"
                        aria-haspopup="dialog"
                        aria-label={t("rights.editLabel", { name: r.subject.display_name, target: placeOf(r) })}
                        onclick={() => onEdit(r.id)}>{t("rights.edit")}</button
                      >
                    {/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/snippet}
      </Paged>
    {/key}
  </section>
{/if}
