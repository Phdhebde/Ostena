<script lang="ts">
  // The gateways (ADR-0053): which are connected, what they reach, and their
  // updates (ADR-0063). The list follows what happens, as long as the page is
  // shown: closer when a machine is being updated.
  import { onMount } from "svelte";
  import { gateways } from "./api";
  import type { GatewayGroup, GatewayList, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { refreshOf, underWay } from "./gateways";
  import { counted, formatWhen, t } from "./i18n.svelte";
  import UpdatesCard from "./UpdatesCard.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();

  let list = $state.raw<GatewayList | null>(null);
  let error = $state<string | null>(null);

  async function load(background: boolean) {
    try {
      list = await gateways.list(background);
      error = null;
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(() => {
    let timer = 0;
    let shown = true;
    const next = async (background: boolean) => {
      await load(background);
      if (shown) {
        timer = window.setTimeout(() => void next(true), refreshOf(list?.groups ?? []));
      }
    };
    void next(false);
    return () => {
      shown = false;
      window.clearTimeout(timer);
    };
  });

  const linked = (g: GatewayGroup) => g.machines.filter((m) => m.link !== undefined).length;
  const lastSeen = (g: GatewayGroup) => Math.max(0, ...g.machines.map((m) => m.last_seen_at ?? 0));
  const behind = (g: GatewayGroup, version: string) =>
    g.machines.some((m) => m.version !== undefined && m.version !== version);
  function networks(g: GatewayGroup): string {
    const all = g.allow.flatMap((r) => r.networks);
    return all.length === 0
      ? t("gateways.noNetwork")
      : all.slice(0, 3).join(", ") + (all.length > 3 ? t("gateways.more", { count: all.length - 3 }) : "");
  }
</script>

<section class="stack" aria-labelledby="titre-gateways">
  <div class="heading">
    <h1 id="titre-gateways" tabindex="-1">{t("title.gateways")}</h1>
    <a class="button" href="#gateways/new"><Icon name="plus" />{t("gateways.new")}</a>
  </div>
  <p class="lead">{t("gateways.intro")}</p>
  {#if error}<ErrorNote code={error} />{/if}
  {#if list === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if list.groups.length === 0}
    <p class="card soft">{t("gateways.none")}</p>
  {:else}
    {@const version = list.version}
    <ul class="lines">
      {#each list.groups as g (g.id)}
        {@const up = linked(g)}
        <li>
          <a class="line line-go" href={`#gateways/${g.id}`}>
            <span class="line-text">
              <span class="line-name">{g.name}</span>
              <span class="muted small">{networks(g)}</span>
            </span>
            <span class="muted">{counted("gateways.destinations", g.destinations)}</span>
            {#if g.machines.some(underWay)}<span class="chip">{t("updates.running")}</span>
            {:else if behind(g, version)}<span class="chip wait">{t("gateways.behind")}</span>{/if}
            {#if g.machines.length === 0}
              <span class="chip wait">{t("gateways.noMachine")}</span>
            {:else if up === 0}
              <span class="chip bad"
                >{lastSeen(g) === 0 ? t("gateways.down") : t("gateways.downSince", { when: formatWhen(lastSeen(g)) })}</span
              >
            {:else if up < g.machines.length}
              <span class="chip wait">{t("gateways.partly", { up, all: g.machines.length })}</span>
            {:else}
              <span class="chip good"><Icon name="check" />{counted("gateways.up", up)}</span>
            {/if}
          </a>
        </li>
      {/each}
    </ul>
    {#if list.groups.some((g) => g.machines.length > 0)}
      <UpdatesCard {list} {session} {onFailure} reload={() => load(true)} />
    {/if}
  {/if}
</section>
