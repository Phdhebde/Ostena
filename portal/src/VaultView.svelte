<script lang="ts">
  // The accounts kept at the vault (ADR-0038, ADR-0059): how they stand,
  // several changed at once. Their rules are set on the vault, by its own
  // administrator. Nothing here says anything of a value.
  import { onMount, untrack } from "svelte";
  import { may } from "./admin-nav";
  import { vault } from "./api";
  import type { ChangeReport, SessionInfo, VaultAccount, VaultFilter, VaultSummary } from "./api";
  import { Batch } from "./batch.svelte";
  import { TONES, nextOf, outcomesOf, standingOf } from "./checkouts";
  import type { Standing } from "./checkouts";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import ListPages from "./ListPages.svelte";
  import { Listing } from "./listing.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Ring from "./Ring.svelte";
  import Segmented from "./Segmented.svelte";
  import { counted, formatCount, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { nameOf } from "./targets";

  interface Props {
    /** Those that need someone, first. */
    attention: boolean;
    session: SessionInfo;
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { attention, session, said, onSaid, onFailure }: Props = $props();

  const FILTERS: readonly VaultFilter[] = ["all", "attention", "seen", "manual"];
  const SIGNS: Readonly<Record<Standing, IconName>> = {
    unknown: "help",
    incident: "alert",
    altered: "alert",
    absent: "alert",
    failing: "alert",
    rotating: "clock",
    seen: "eye",
    ready: "check",
  };
  /** Orders of this many accounts at once: what the core takes. */
  const ORDER = 100;

  const keeps = $derived(may(session, "machines.accounts"));
  let filter = $state<VaultFilter>(untrack(() => (attention ? "attention" : "all")));
  let sum = $state.raw<VaultSummary | null>(null);
  let down = $state<string | undefined>(undefined);
  const list = new Listing<VaultAccount>(
    async (part) => {
      const found = await vault.accounts(part, filter);
      down = found.unavailable;
      return { items: found.accounts, total: found.total };
    },
    (e) => onFailure(e),
  );
  const now = Math.floor(Date.now() / 1000);

  /** Those chosen, on several pages; another question forgets them. */
  let chosen = $state.raw<ReadonlySet<string>>(new Set());
  let gathering = $state(false);
  const batch = new Batch<string[]>((e) => onFailure(e));
  let results = $state.raw<ChangeReport["results"]>([]);
  const told = $derived(outcomesOf(results));

  function choose(some: readonly VaultAccount[], on: boolean) {
    const next = new Set(chosen);
    for (const a of some) {
      if (on) {
        next.add(a.id);
      } else {
        next.delete(a.id);
      }
    }
    chosen = next;
    results = [];
  }
  function askAgain() {
    chosen = new Set();
    void list.restart();
  }
  /** Every one the search finds, on every page. */
  async function chooseAll() {
    gathering = true;
    try {
      const all: VaultAccount[] = [];
      for (let more = true; more; ) {
        const part = await vault.accounts({ search: list.search, offset: all.length, limit: 200 }, filter);
        all.push(...part.accounts);
        more = part.truncated && part.accounts.length > 0;
      }
      choose(all, true);
    } catch (e) {
      list.error = onFailure(e);
    }
    gathering = false;
  }
  function changeNow() {
    const ids = [...chosen];
    const parts = Array.from({ length: Math.ceil(ids.length / ORDER) }, (_, i) => ids.slice(i * ORDER, (i + 1) * ORDER));
    results = [];
    onSaid("");
    void batch.run(
      parts,
      async (some) => {
        results = [...results, ...(await vault.change(some)).results];
      },
      async () => {
        chosen = new Set(batch.refused.flatMap((r) => r.item));
        await Promise.all([list.load(), count()]);
        document.getElementById("vault-result")?.focus();
      },
    );
  }

  async function count() {
    try {
      sum = await vault.summary();
    } catch (e) {
      list.error = onFailure(e);
    }
  }
  onMount(() => {
    void count();
    void list.load();
    return () => {
      list.stop();
      onSaid("");
    };
  });

  function nextWords(a: VaultAccount): string {
    const next = nextOf(a, now);
    return next === null ? "" : next.kind === "at" ? formatWhen(next.when) : t(`vault.next.${next.kind}`);
  }
</script>

{#snippet number(count: number, key: string)}
  <li><strong>{formatCount(count)}</strong><span>{t(key as Key)}</span></li>
{/snippet}

<section class="stack" aria-labelledby="titre-vault">
  {#if sum === null}
    <h1 id="titre-vault" tabindex="-1">{t("title.vault")}</h1>
    {#if list.error}<ErrorNote code={list.error} />{:else}<p class="muted">{t("vault.loading")}</p>{/if}
  {:else if !sum.configured}
    <div class="band">
      <Ring kind="big" waves />
      <div class="band-words">
        <h1 id="titre-vault" tabindex="-1">{t("vault.noneTitle")}</h1>
        <p class="lead">{t("vault.noneWhy")}</p>
        <a class="button" href="#vault/link">{t("vault.link")}</a>
      </div>
    </div>
  {:else}
    <div class="band">
      <Ring kind="big" waves />
      <div class="band-words">
        <h1 id="titre-vault" tabindex="-1">{counted("vault.scene", sum.total)}</h1>
        <p class="lead">{t("vault.sceneWhy")}</p>
        {#if sum.unavailable === undefined && sum.total > 0}
          <ul class="band-numbers">
            {@render number(sum.counted - sum.attention - sum.changing - sum.seen, "vault.count.ready")}
            {@render number(sum.changing, "vault.count.changing")}
            {#if sum.seen > 0}{@render number(sum.seen, "vault.count.seen")}{/if}
            {@render number(sum.attention, "vault.count.attention")}
          </ul>
          {#if sum.counted < sum.total}<p>{t("vault.countedOnly", { count: formatCount(sum.counted) })}</p>{/if}
        {/if}
      </div>
    </div>
    {#if down !== undefined || sum.unavailable !== undefined}
      <div class="flash bad" role="alert"><p>{t("vault.unavailable")} <span class="code">({down ?? sum.unavailable})</span></p></div>
    {/if}
    <div id="vault-result" class={said === "" && told.length === 0 ? "visually-hidden" : "outcome"} role="status" tabindex="-1">
      {#if told.length === 0}<p>{said}</p>{/if}
      {#each told as o (o.outcome)}
        <p>{counted(`vault.did.${o.outcome}`, o.count)}</p>
      {/each}
    </div>
    {#if !batch.running && batch.refused[0] !== undefined}<ErrorNote code={batch.refused[0].code} />{/if}

    <div class="search-row">
      <div class="search">
        <label class="visually-hidden" for="vault-search">{t("vault.search")}</label>
        <Icon name="search" />
        <input
          id="vault-search"
          type="search"
          maxlength="64"
          placeholder={t("vault.search")}
          bind:value={list.search}
          oninput={() => {
            chosen = new Set();
            list.typed();
          }}
        />
      </div>
      {#if keeps}<a class="button" href="#vault/new"><Icon name="plus" />{t("vault.add")}</a>{/if}
    </div>
    <div class="list-bar">
      {#if batch.running}
        <div class="picked" role="group" aria-label={t("vault.many.actions")}>
          <label class="picked-count" for="vault-progress">{t("vault.many.running")}</label>
          <progress id="vault-progress" value={batch.tried} max={batch.total}></progress>
        </div>
      {:else if chosen.size > 0}
        <div class="picked" role="group" aria-label={t("vault.many.actions")}>
          <p class="picked-count" role="status">{counted("vault.many.chosen", chosen.size)}</p>
          {#if chosen.size < list.total && (list.items ?? []).every((a) => chosen.has(a.id))}
            <button type="button" class="picked-all" disabled={gathering} onclick={() => void chooseAll()}
              >{t("people.many.all", { total: formatCount(list.total) })}</button
            >
          {/if}
          <button type="button" onclick={changeNow}><Icon name="turn" />{t("vault.changeNow")}</button>
          <button type="button" class="round" aria-label={t("people.many.none")} onclick={() => (chosen = new Set())}><Icon name="close" /></button>
        </div>
      {:else}
        <Segmented
          legend={t("people.show")}
          name="vault-filter"
          value={filter}
          options={FILTERS.map((f) => ({ value: f, label: t(`vault.filter.${f}` as Key) }))}
          onChange={(f) => {
            filter = f;
            askAgain();
          }}
        />
      {/if}
    </div>
    {#if list.error}<ErrorNote code={list.error} />{/if}
    <p class="visually-hidden" role="status">{list.items === null ? "" : counted("vault.found", list.total)}</p>
    {#if list.items === null}
      <p class="muted">{list.error === null ? t("app.loading") : ""}</p>
    {:else if list.total === 0}
      <p class="lead">
        {list.search.trim() !== "" ? t("admin.noMatch") : filter === "all" ? t("vault.empty") : down === undefined ? t(`vault.empty.${filter}` as Key) : ""}
      </p>
    {:else}
      {@const part = list.items}
      {@const here = part.filter((a) => chosen.has(a.id)).length}
      <div class="card list-card">
        <table class="list-table">
          <thead>
            <tr>
              {#if keeps}
                <th scope="col" class="pick">
                  <label>
                    <input
                      type="checkbox"
                      aria-label={t("people.many.page")}
                      checked={here === part.length}
                      indeterminate={here > 0 && here < part.length}
                      disabled={batch.running}
                      onchange={(e) => choose(part, e.currentTarget.checked)}
                    />
                  </label>
                </th>
              {/if}
              <th scope="col">{t("vault.col.account")}</th>
              <th scope="col">{t("vault.col.state")}</th>
              <th scope="col" class="wide-only">{t("vault.col.changed")}</th>
              <th scope="col" class="wide-only">{t("vault.col.next")}</th>
              <th scope="col" class="wide-only">{t("vault.col.shown")}</th>
            </tr>
          </thead>
          <tbody>
            {#each part as a (a.id)}
              {@const standing = standingOf(a)}
              {@const s = a.state}
              <tr class:picked-row={chosen.has(a.id)}>
                {#if keeps}
                  <td class="pick">
                    <label>
                      <input
                        type="checkbox"
                        aria-label={t("vault.many.choose", { account: a.account, name: nameOf(a) })}
                        checked={chosen.has(a.id)}
                        disabled={batch.running}
                        onchange={(e) => choose([a], e.currentTarget.checked)}
                      />
                    </label>
                  </td>
                {/if}
                <th scope="row">
                  <a class="list-go" href={`#vault/${a.id}`}>
                    <span class="list-name"><strong>{nameOf(a)}</strong><span class="muted">{a.account}</span></span>
                  </a>
                </th>
                <td><span class={`chip ${TONES[standing]}`}><Icon name={SIGNS[standing]} />{t(`vaultState.${standing}` as Key)}</span></td>
                <td class="wide-only">{s?.changed_at === undefined ? "" : formatWhen(s.changed_at)}</td>
                <td class="wide-only">{nextWords(a)}</td>
                <td class="wide-only">{s === undefined ? "" : t(s.shown_for_mins === undefined ? "vault.shown.nobody" : "vault.shown.agreed")}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <ListPages {list} label={t("vault.pages")} />
    {/if}
  {/if}
</section>

{#if batch.pending}
  <ReauthDialog {session} onDone={() => batch.confirmed()} onCancel={() => batch.stop()} {onFailure} />
{/if}
