<script lang="ts">
  // The home page (ADR-0037): the destinations the user may open, the last
  // ones used first. One click opens the session in the browser; a closed
  // destination leads to a request. Nothing is decided here: the core gives
  // the catalogue and decides on each opening (ADR-0022).
  import { onMount, tick, untrack } from "svelte";
  import { accessRequests, accessSessions, catalog } from "./api";
  import type { AccessProtocol, AccessRequestItem, Catalog, CatalogAccess, CatalogItem, Protocol } from "./api";
  import AccessDetails from "./AccessDetails.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import { keepTitle } from "./focus";
  import { formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { byLastUse, centreOf, isAway, mainAccess, matches, nameOf, techOf } from "./targets";
  import type { Point, Target } from "./targets";
  import type { NoticeGate } from "./native-notice";

  interface Props {
    firstName: string;
    /** Counts the returns to this page, which stays under the sessions: at
     *  each one, a right may have ended since (or been granted). */
    visits: number;
    /** The information notice before a grant for a native client. */
    nativeNotice: NoticeGate;
    onOpen: (target: Target, from: Point) => void;
    onRequest: (resource: string, account: string, protocol: Protocol) => void;
    onEmergency: (item: CatalogItem, access: CatalogAccess) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { firstName, visits, nativeNotice, onOpen, onRequest, onEmergency, onFailure }: Props = $props();

  /** Beyond these, a compact list: a page of tiles stays readable. */
  const MAX_TILES = 15;
  const ICONS: Record<Protocol, IconName> = { ssh: "terminal", rdp: "screen", vnc: "screen", web: "globe" };

  let list = $state<Catalog | null>(null);
  let requests = $state<AccessRequestItem[]>([]);
  let query = $state("");
  let searched = "";
  let error = $state<string | null>(null);
  let details = $state<CatalogItem | null>(null);
  let returnTo: HTMLElement | null = null;
  let recent = $state.raw<{ resource: string; account: string }[]>([]);
  let later: number | undefined;

  onMount(load);

  let seen = untrack(() => visits);
  $effect(() => {
    if (visits !== seen) {
      seen = visits;
      void load();
    }
  });

  async function load() {
    try {
      // The order and the requests only help: the catalogue alone counts.
      const [items, sessions, mine] = await Promise.all([
        catalog(searched),
        accessSessions().catch(() => []),
        accessRequests(true).catch(() => []),
      ]);
      recent = sessions;
      requests = mine;
      error = null;
      await keepTitle("titre-home", () => {
        list = { ...items, items: byLastUse(items.items, recent) };
      });
    } catch (e) {
      error = onFailure(e);
    }
  }

  let shown = $derived((list?.items ?? []).filter((i) => matches(i, query)));
  let empty = $derived(list !== null && list.items.length === 0 && query === "");
  /** The last destinations used that open here, one click away. */
  let again = $derived(
    (list?.items ?? [])
      .filter((i) => mainAccess(i)?.browser === true && recent.some((s) => techOf(s) === techOf(i)))
      .slice(0, 3),
  );
  // The bordeaux tile: the last destination used, open now, first of the page.
  let hero = $derived(query.trim() === "" ? (shown.find((i) => mainAccess(i)?.browser === true) ?? null) : null);
  let ordered = $derived(hero === null ? shown : [hero, ...shown.filter((i) => i !== hero)]);
  // The technical name too, where the name alone does not tell two apart.
  let twice = $derived.by(() => {
    const seen = new Set<string>();
    const out = new Set<string>();
    for (const i of list?.items ?? []) {
      const name = nameOf(i);
      (seen.has(name) ? out : seen).add(name);
    }
    return out;
  });

  /** Beyond the list given by the core, it searches itself. */
  function typed() {
    window.clearTimeout(later);
    if (list === null || (!list.truncated && searched === "")) {
      return;
    }
    later = window.setTimeout(async () => {
      searched = query.trim();
      try {
        const found = await catalog(searched);
        list = { ...found, items: byLastUse(found.items, recent) };
      } catch (e) {
        error = onFailure(e);
      }
    }, 300);
  }

  function enter(event: SubmitEvent) {
    event.preventDefault();
    if (query.trim() !== "") {
      // The first destination of the page, as if it was clicked.
      document.querySelector<HTMLButtonElement>("#destinations [data-go]")?.click();
    }
  }

  /** The request that waits or was granted for a closed destination. */
  function requestOf(item: CatalogItem): AccessRequestItem | undefined {
    const now = Date.now() / 1000;
    return requests.find(
      (r) =>
        techOf(r) === techOf(item) &&
        (r.state === "pending" || (r.state === "approved" && r.valid_from !== null && r.valid_from > now)),
    );
  }

  function go(item: CatalogItem, access: CatalogAccess | null, event: Event) {
    if (access === null) {
      if (isAway(item)) {
        show(item, event);
      } else if (requestOf(item) !== undefined) {
        window.location.hash = "#requests";
      } else {
        onRequest(item.resource, item.account, item.accesses[0]?.protocol ?? "ssh");
      }
    } else if (access.browser) {
      onOpen(
        {
          resource: item.resource,
          account: item.account,
          protocol: access.protocol as AccessProtocol,
          name: nameOf(item),
          isolated: access.isolated === true,
          ...(access.protocol === "web" && item.start_url !== undefined ? { startUrl: item.start_url } : {}),
        },
        centreOf(event),
      );
    } else {
      show(item, event);
    }
  }

  function show(item: CatalogItem, event: Event) {
    returnTo = event.currentTarget as HTMLElement;
    details = item;
  }

  async function hide() {
    details = null;
    await tick();
    returnTo?.focus();
  }

  /** What the destination is, or why it is closed. */
  function subtitle(item: CatalogItem): string {
    const access = mainAccess(item);
    if (access !== null) {
      if (!access.browser && item.supervised === true) {
        return t("home.supervised");
      }
      return t((access.browser ? `kind.${access.protocol}` : "home.native") as Key);
    }
    if (isAway(item)) {
      return t("home.elsewhere");
    }
    const asked = requestOf(item);
    if (asked === undefined) {
      return t("home.closed");
    }
    return asked.state === "pending" || asked.valid_from === null
      ? t("home.waiting")
      : t("home.opens", { when: formatWhen(asked.valid_from) });
  }

  function look(item: CatalogItem): string {
    const access = mainAccess(item);
    if (access === null) {
      return requestOf(item)?.state === "approved" ? "granted" : "closed";
    }
    return access.protocol;
  }
</script>

{#snippet art(kind: string)}
  <span class="art" aria-hidden="true">
    {#if kind === "ssh"}
      <span class="prompt">~ $ <span class="cursor"></span></span>
    {:else if kind === "web"}
      <svg viewBox="0 0 220 78" preserveAspectRatio="none"
        ><path class="a" d="M2 62 L30 48 L58 56 L88 26 L116 38 L146 14 L176 30 L218 8" /></svg
      >
    {:else if kind === "closed" || kind === "granted"}
      <svg class="square" viewBox="0 0 78 78"
        ><circle class="b" cx="39" cy="39" r="35" /><path class="c" d="M39 19v20l13 8" /></svg
      >
    {:else}
      <svg class="desk" viewBox="0 0 132 78"
        ><rect class="k" x="0" y="0" width="84" height="54" rx="8" /><rect
          class="f"
          x="44"
          y="22"
          width="88"
          height="56"
          rx="8"
        /></svg
      >
    {/if}
  </span>
{/snippet}

{#snippet words(item: CatalogItem)}
  <span class="tile-name">{nameOf(item)}</span>
  <span class="tile-sub">
    {subtitle(item)}{#if twice.has(nameOf(item))}<span class="mono tile-tech">{techOf(item)}</span>{/if}
  </span>
{/snippet}

{#snippet more(item: CatalogItem)}
  <button
    type="button"
    class="round more"
    aria-label={t("home.details", { name: nameOf(item), target: techOf(item) })}
    onclick={(e) => show(item, e)}><Icon name="more" /></button
  >
{/snippet}

<div class="scene">
  <Ring kind="big" waves />
  <div class="scene-words">
    {#if empty}
      <h1 id="titre-home" tabindex="-1">{t("home.welcome", { name: firstName })}</h1>
      <p class="lead">{t("home.empty")}</p>
      <a class="button" href="#request">{t("home.first")}</a>
    {:else}
      <h1 id="titre-home" tabindex="-1">{t("home.title", { name: firstName })}</h1>
      <form class="search" role="search" onsubmit={enter}>
        <label class="visually-hidden" for="home-search">{t("home.search")}</label>
        <Icon name="search" />
        <input
          id="home-search"
          type="search"
          maxlength="64"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          placeholder={t("home.searchHint")}
          bind:value={query}
          oninput={typed}
        />
      </form>
      {#if again.length > 0}
        <ul class="again" aria-label={t("home.resume")}>
          {#each again as item (techOf(item))}
            <li>
              <button type="button" onclick={(e) => go(item, mainAccess(item), e)}>
                <Icon name={ICONS[mainAccess(item)?.protocol ?? "ssh"]} />{nameOf(item)}
                {#if twice.has(nameOf(item))}<span class="mono">{techOf(item)}</span>{/if}
              </button>
            </li>
          {/each}
        </ul>
      {/if}
    {/if}
  </div>
</div>
{#if !empty}
  <div class="places">
    {#if error}<ErrorNote code={error} />{/if}
    <p class="visually-hidden" role="status">
      {#if list === null}{error === null ? t("home.loading") : ""}{:else if query.trim() !== ""}{t("home.count", {
          count: shown.length,
        })}{/if}
    </p>
    <div id="destinations">
      {#if list !== null && shown.length === 0}
        <p class="lead">{t("home.none")} <a href="#request">{t("home.noneRequest")}</a></p>
      {/if}
      <ul class="tiles">
        {#each ordered.slice(0, MAX_TILES) as item (techOf(item))}
          {@const access = mainAccess(item)}
          <li class={item === hero ? "tile hero" : `tile ${look(item)}`}>
            <button type="button" class="tile-go" data-go onclick={(e) => go(item, access, e)}>
              {#if item === hero}
                <Ring />
                {@render words(item)}
              {:else}
                {@render art(look(item))}
                {@render words(item)}
              {/if}
            </button>
            {@render more(item)}
          </li>
        {/each}
        {#if list !== null && query.trim() === ""}
          <li class="tile other">
            <a class="tile-go" href="#request">
              <span class="other-sign"><Icon name="plus" /></span>
              <span class="tile-name">{t("home.other")}</span>
              <span class="tile-sub">{t("home.otherWhy")}</span>
            </a>
          </li>
        {/if}
      </ul>
      {#if ordered.length > MAX_TILES}
        <h2>{t("home.others")}</h2>
        <ul class="lines">
          {#each ordered.slice(MAX_TILES) as item (techOf(item))}
            <li class="line">
              <button type="button" class="line-go" data-go onclick={(e) => go(item, mainAccess(item), e)}>
                {@render words(item)}
              </button>
              {@render more(item)}
            </li>
          {/each}
        </ul>
      {/if}
      {#if list?.truncated}
        <p class="muted">{t("home.truncated")}</p>
      {/if}
    </div>
  </div>
{/if}

{#if details !== null}
  {@const item = details}
  <AccessDetails
    {item}
    {nativeNotice}
    onOpen={(access, e) => go(item, access, e)}
    onRequest={(access) => onRequest(item.resource, item.account, access.protocol)}
    onEmergency={(access) => onEmergency(item, access)}
    {onFailure}
    onClose={() => void hide()}
  />
{/if}
