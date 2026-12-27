<script lang="ts">
  // Who goes where when there are too many to draw one by one (ADR-0058):
  // groups on both sides, a line as wide as the accesses it stands for. A
  // row leads to its own accesses; few enough, they are drawn one by one.
  import type { GroupedMap, MapNode } from "./api";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { counted, formatCount, t } from "./i18n.svelte";

  interface Props {
    map: GroupedMap;
    /** Looks at the accesses of a row. */
    onLook: (side: "from" | "to", node: MapNode) => void;
  }
  let { map, onLook }: Props = $props();

  /** The height of a row, in the units of the drawing. */
  const ROW = 76;
  let at = $state<{ side: "from" | "to"; row: number } | null>(null);
  const height = $derived(Math.max(map.from.length, map.to.length) * ROW);
  const middle = (row: number) => row * ROW + ROW / 2;
  const lineOf = (from: number, to: number) => `M0 ${middle(from)} C50 ${middle(from)} 50 ${middle(to)} 100 ${middle(to)}`;
  const most = $derived(Math.max(1, ...map.links.map((l) => l.rights)));
  /** From a thread to a ribbon. */
  const widthOf = (n: number) => Math.round((1.5 + 14 * Math.sqrt(n / most)) * 10) / 10;
  const ownOf = (l: { from: number; to: number }) => at !== null && l[at.side] === at.row;

  const ICONS: Readonly<Record<MapNode["kind"], IconName>> = {
    people: "user",
    user_group: "users",
    gateway: "gate",
    account_group: "server",
    others: "list",
  };
  const nameOf = (n: MapNode) =>
    n.kind === "people"
      ? counted("people.found", n.count)
      : n.kind === "gateway"
        ? t("map.behind", { name: n.name })
        : n.kind === "others"
          ? counted("map.rest", n.count)
          : n.name;
  const hintOf = (n: MapNode) =>
    [
      n.kind === "people" ? t("map.alone") : n.kind === "gateway" ? counted("map.accounts", n.count) : "",
      counted("teams.accesses", n.rights),
    ]
      .filter((x) => x !== "")
      .join(", ");
</script>

{#snippet side(which: "from" | "to", nodes: readonly MapNode[], label: string)}
  <ul class="map-side" aria-label={label}>
    {#each nodes as n, row (row)}
      <li>
        <button
          type="button"
          class="map-node"
          onclick={() => onLook(which, n)}
          onpointerenter={() => (at = { side: which, row })}
          onpointerleave={() => (at = null)}
          onfocus={() => (at = { side: which, row })}
          onblur={() => (at = null)}
        >
          <span class="face small thing"><Icon name={ICONS[n.kind]} /></span>
          <span class="pick-text"><strong>{nameOf(n)}</strong><span class="muted">{hintOf(n)}</span></span>
        </button>
      </li>
    {/each}
  </ul>
{/snippet}

<div class="card map">
  <div class="map-columns">
    {@render side("from", map.from, t("give.who.title"))}
    <svg class="map-lines grouped" viewBox={`0 0 100 ${height}`} {height} preserveAspectRatio="none" aria-hidden="true">
      {#each map.links as l (`${l.from} ${l.to}`)}
        <g stroke-width={widthOf(l.rights)}>
          <path class:lit={ownOf(l)} class:dim={at !== null && !ownOf(l)} d={lineOf(l.from, l.to)} />
        </g>
      {/each}
    </svg>
    {@render side("to", map.to, t("give.where.title"))}
  </div>
  <div class="map-foot"><p class="muted">{t("map.grouped", { total: formatCount(map.total) })}</p></div>
</div>
