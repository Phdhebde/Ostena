<script lang="ts">
  // The machines and the privileged accounts of a directory (ADR-0067):
  // read on demand, chosen, then created as the lines of a file are.
  import { onMount, tick } from "svelte";
  import { may } from "./admin-nav";
  import { ApiError, destinations, discovery } from "./api";
  import type { DiscoveredMachine, DiscoverySource, MachineKind, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import ImportLines from "./ImportLines.svelte";
  import ListPages from "./ListPages.svelte";
  import Pages from "./Pages.svelte";
  import Segmented from "./Segmented.svelte";
  import { MAX_LINES, linesOf } from "./destinations-import";
  import type { ImportLine } from "./destinations-import";
  import { nameOf } from "./gateways";
  import { counted, daysFromToday, formatCount, formatDate, formatWhen, t } from "./i18n.svelte";
  import { Listing } from "./listing.svelte";
  import { SIZES } from "./pages";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();

  const KINDS: readonly MachineKind[] = ["server", "workstation", "controller", "other"];
  let sources = $state.raw<DiscoverySource[] | null>(null);
  let at = $state("");
  let error = $state<string | null>(null);
  let reading = $state(false);
  let look = $state<"machines" | "accounts">("machines");
  let known = $state<"no" | "yes" | "all">("no");
  let kind = $state<MachineKind | "">("");
  /** Those chosen, by DNS name: they stay chosen on the other pages. */
  let chosen = $state.raw<ReadonlyMap<string, DiscoveredMachine>>(new Map());
  let gathering = $state(false);
  let step = $state<"choose" | "prepare" | "lines">("choose");
  let gateways = $state.raw<string[]>([]);
  let group = $state("");
  let accounts = $state("");
  let lines = $state<ImportLine[]>([]);
  let accountPage = $state(1);
  let accountSize = $state(SIZES[0] ?? 25);

  const source = $derived(sources?.find((s) => s.name === at));
  const found = $derived(source?.reading);
  const asked = () => ({ source: at, kind: kind === "" ? undefined : kind, known: known === "all" ? undefined : known });

  /** The core keeps a reading half an hour: then the page says so. */
  function failed(e: unknown): string | null {
    if (e instanceof ApiError && e.code === "CORE-E009") {
      void load();
      return null;
    }
    return onFailure(e);
  }
  const list = new Listing<DiscoveredMachine>(async (part) => {
    const answer = await discovery.machines(part, asked());
    return { items: answer.machines, total: answer.total };
  }, failed);

  async function load() {
    try {
      sources = await discovery.sources();
      if (source === undefined) {
        at = (sources.find((s) => s.reading !== undefined) ?? sources.find((s) => s.readable) ?? sources[0])?.name ?? "";
      }
      error = null;
      if (found !== undefined) {
        await list.restart();
      }
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(() => {
    void load();
    return () => list.stop();
  });

  function turnTo(name: string) {
    at = name;
    chosen = new Map();
    list.items = null;
    accountPage = 1;
    error = null;
    if (found !== undefined) {
      void list.restart();
    }
  }

  async function readIt() {
    reading = true;
    error = null;
    try {
      sources = await discovery.read(at);
      chosen = new Map();
      accountPage = 1;
      await list.restart();
    } catch (e) {
      error = onFailure(e);
    }
    reading = false;
  }

  const free = (some: readonly DiscoveredMachine[]) => some.filter((m) => m.destination === undefined);
  const onPage = $derived(free(list.items ?? []));
  const here = $derived(onPage.filter((m) => chosen.has(m.host)).length);
  function choose(some: readonly DiscoveredMachine[], on: boolean) {
    const next = new Map(chosen);
    for (const m of some) {
      if (!on) {
        next.delete(m.host);
      } else if (next.size < MAX_LINES) {
        next.set(m.host, m);
      }
    }
    chosen = next;
  }
  /** Those the search finds on every page, as many as one list creates. */
  async function chooseAll() {
    gathering = true;
    try {
      const all: DiscoveredMachine[] = [];
      for (let offset = 0, more = true; more && all.length < MAX_LINES; offset += 200) {
        const answer = await discovery.machines({ search: list.search, offset, limit: 200 }, { ...asked(), known: "no" });
        all.push(...answer.machines);
        more = offset + 200 < answer.total;
      }
      choose(all, true);
    } catch (e) {
      error = failed(e);
    }
    gathering = false;
  }

  async function goTo(next: typeof step) {
    step = next;
    await tick();
    document.getElementById(next === "choose" ? "titre-admin" : next === "prepare" ? "titre-ouvrir" : "titre-lignes")?.focus();
  }
  async function prepare() {
    try {
      gateways = (await destinations.list({ limit: 1 })).groups;
      group = gateways.includes(group) ? group : (gateways[0] ?? "");
      error = null;
      await goTo("prepare");
    } catch (e) {
      error = onFailure(e);
    }
  }
  function suggest(event: Event & { currentTarget: HTMLSelectElement }) {
    const account = event.currentTarget.value;
    if (account !== "") {
      accounts = accounts.trim() === "" ? account : `${accounts.trim().replace(/,$/, "")}, ${account}`;
    }
    event.currentTarget.value = "";
  }
  async function check(event: SubmitEvent) {
    event.preventDefault();
    const machines = [...chosen.values()];
    try {
      const names = [...new Set(machines.map((m) => nameOf(m.name)).filter((n) => n !== ""))];
      lines = linesOf(machines, group, accounts, names.length === 0 ? [] : await destinations.known(names));
      error = null;
      await goTo("lines");
    } catch (e) {
      error = onFailure(e);
    }
  }
  /** Those created are no longer to add. */
  function backToChoice() {
    if (step === "lines") {
      chosen = new Map();
      void load();
    }
    void goTo("choose");
  }

  const everyAccount = $derived(found?.accounts ?? []);
  const accountsShown = $derived(everyAccount.slice((accountPage - 1) * accountSize, accountPage * accountSize));
  const unused = (when: number | undefined) => when === undefined || daysFromToday(when) < -90;
</script>

<section class="stack" aria-labelledby="titre-admin">
  <a class="back" href="#admin"><Icon name="back" />{t("admin.resources")}</a>
  <h1 id="titre-admin" tabindex="-1">{t("discovery.title")}</h1>
  <p class="lead">{t("discovery.intro")}</p>
  {#if error}<ErrorNote code={error} />{/if}

  {#if sources === null}
    {#if error === null}<p class="muted">{t("app.loading")}</p>{/if}
  {:else if source === undefined}
    <div class="card soft stack">
      <p>{t("discovery.none")}</p>
      <div class="actions"><a class="button secondary" href="#admin/import">{t("destinations.import")}</a></div>
    </div>
  {:else if step === "choose"}
    <section class="card discovery-source" aria-label={t("discovery.source")}>
      {#if sources.length > 1}
        <div class="field">
          <label for="discovery-source">{t("discovery.source")}</label>
          <select id="discovery-source" value={at} disabled={reading} onchange={(e) => turnTo(e.currentTarget.value)}>
            {#each sources as s (s.name)}<option value={s.name}>{s.name}</option>{/each}
          </select>
        </div>
      {:else}
        <p><span class="muted">{t("discovery.source")}</span> <strong class="mono">{source.name}</strong></p>
      {/if}
      <p role="status">
        {#if reading}
          {t("discovery.reading")}
        {:else if !source.readable}
          {t("discovery.unreadable")}
        {:else if found !== undefined}
          {t("discovery.readAt", {
            when: formatWhen(found.read_at),
            machines: formatCount(found.machines),
            known: formatCount(found.known),
          })}
          {#if found.skipped > 0}{counted("discovery.skipped", found.skipped)}{/if}
        {/if}
      </p>
      {#if source.readable}
        <button type="button" class={found === undefined ? "" : "secondary"} disabled={reading} onclick={() => void readIt()}
          >{t(found === undefined ? "discovery.read" : "discovery.again")}</button
        >
      {/if}
    </section>

    {#if found !== undefined}
      <div class="discovery-look">
        <Segmented
          legend={t("discovery.look")}
          name="discovery-look"
          value={look}
          options={[
            { value: "machines", label: t("discovery.look.machines") },
            { value: "accounts", label: t("discovery.look.accounts", { count: everyAccount.length }) },
          ]}
          onChange={(v) => (look = v)}
        />
      </div>
      {#if look === "accounts"}
        <p>{t("discovery.accountsIntro")}</p>
        {#if everyAccount.length === 0}
          <p class="lead">{t("discovery.accountsNone")}</p>
        {:else}
          <div class="card list-card">
            <table class="list-table">
              <thead>
                <tr>
                  <th scope="col">{t("discovery.account")}</th>
                  <th scope="col" class="wide-only">{t("discovery.groups")}</th>
                  <th scope="col">{t("discovery.lastUse")}</th>
                  <th scope="col">{t("discovery.password")}</th>
                  <th scope="col" class="wide-only">{t("discovery.opens")}</th>
                </tr>
              </thead>
              <tbody>
                {#each accountsShown as a (a.account)}
                  <tr>
                    <th scope="row"><span class="list-name"><strong>{a.display_name}</strong> <span class="mono muted">{a.account}</span></span></th>
                    <td class="wide-only">{a.groups.join(", ")}</td>
                    <td>
                      {a.seen_at === undefined ? t("discovery.never") : formatDate(a.seen_at)}
                      {#if unused(a.seen_at)}<br /><span class="chip wait">{t("discovery.unused")}</span>{/if}
                    </td>
                    <td>
                      {#if a.password_changed_at !== undefined}{t("discovery.changed", { when: formatDate(a.password_changed_at) })}{/if}
                      {#if a.never_expires}<br /><span class="chip wait">{t("discovery.neverExpires")}</span>{/if}
                    </td>
                    <td class="wide-only">{formatCount(a.destinations)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          <Pages
            page={accountPage}
            size={accountSize}
            total={everyAccount.length}
            label={t("discovery.accountsPages")}
            onPage={(n) => (accountPage = n)}
            onSize={(n) => {
              accountSize = n;
              accountPage = 1;
            }}
          />
        {/if}
      {:else}
        <div class="search">
          <label class="visually-hidden" for="discovery-search">{t("discovery.search")}</label>
          <Icon name="search" />
          <input
            id="discovery-search"
            type="search"
            maxlength="64"
            placeholder={t("discovery.searchHint")}
            bind:value={list.search}
            oninput={() => list.typed()}
          />
        </div>
        {#if list.error}<ErrorNote code={list.error} />{/if}
        <div class="list-bar">
          {#if chosen.size > 0}
            <div class="picked" role="group" aria-label={t("discovery.actions")}>
              <p class="picked-count" role="status">{counted("discovery.chosen", chosen.size)}</p>
              {#if known === "no" && chosen.size < Math.min(list.total, MAX_LINES) && here === onPage.length}
                <button type="button" class="picked-all" disabled={gathering} onclick={() => void chooseAll()}
                  >{t(list.total > MAX_LINES ? "discovery.most" : "discovery.all", { total: formatCount(Math.min(list.total, MAX_LINES)) })}</button
                >
              {/if}
              <button type="button" onclick={() => void prepare()}><Icon name="plus" />{t("discovery.prepare")}</button>
              <button type="button" class="round" aria-label={t("discovery.unchoose")} onclick={() => (chosen = new Map())}
                ><Icon name="close" /></button
              >
            </div>
          {:else}
            <Segmented
              legend={t("discovery.show")}
              name="discovery-known"
              value={known}
              options={(["no", "yes", "all"] as const).map((v) => ({ value: v, label: t(`discovery.known.${v}`) }))}
              onChange={(v) => {
                known = v;
                void list.restart();
              }}
            />
            <select
              class="discovery-kind"
              aria-label={t("discovery.kind")}
              value={kind}
              onchange={(e) => {
                kind = KINDS.find((k) => k === e.currentTarget.value) ?? "";
                void list.restart();
              }}
            >
              <option value="">{t("discovery.kind.all")}</option>
              {#each KINDS as k (k)}<option value={k}>{t(`discovery.kind.${k}`)}</option>{/each}
            </select>
            <p class="muted" role="status">{list.items === null ? "" : counted("discovery.found", list.total)}</p>
          {/if}
        </div>
        {#if list.items === null}
          <p class="muted">{list.error === null ? t("app.loading") : ""}</p>
        {:else if list.items.length === 0}
          <p class="lead">{t("discovery.noMatch")}</p>
        {:else}
          <div class="card list-card">
            <table class="list-table">
              <thead>
                <tr>
                  <th scope="col" class="pick">
                    <label>
                      <input
                        type="checkbox"
                        aria-label={t("discovery.page")}
                        checked={onPage.length > 0 && here === onPage.length}
                        indeterminate={here > 0 && here < onPage.length}
                        disabled={onPage.length === 0}
                        onchange={(e) => choose(onPage, e.currentTarget.checked)}
                      />
                    </label>
                  </th>
                  <th scope="col">{t("discovery.machine")}</th>
                  <th scope="col">{t("discovery.system")}</th>
                  <th scope="col" class="wide-only">{t("discovery.place")}</th>
                  <th scope="col" class="wide-only">{t("discovery.seen")}</th>
                </tr>
              </thead>
              <tbody>
                {#each list.items as m (m.host)}
                  <tr class:picked-row={chosen.has(m.host)}>
                    <td class="pick">
                      {#if m.destination === undefined}
                        <label>
                          <input
                            type="checkbox"
                            aria-label={t("discovery.choose", { name: m.name })}
                            checked={chosen.has(m.host)}
                            onchange={(e) => choose([m], e.currentTarget.checked)}
                          />
                        </label>
                      {/if}
                    </td>
                    <th scope="row">
                      <span class="list-name"><strong>{m.name}</strong> <span class="mono muted">{m.host}</span></span>
                      {#if m.destination !== undefined}
                        <span class="chip good"><Icon name="check" />{t("discovery.known.yes")}</span>
                      {/if}
                    </th>
                    <td>{m.system ?? t(`discovery.kind.${m.kind}`)}{#if m.kind === "controller"}<br /><span class="chip">{t("discovery.kind.controller")}</span>{/if}</td>
                    <td class="wide-only">{m.place}</td>
                    <td class="wide-only">{m.seen_at === undefined ? t("discovery.never") : formatDate(m.seen_at)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
          <ListPages {list} label={t("discovery.pages")} />
        {/if}
      {/if}
    {/if}
  {:else}
    <div><button type="button" class="link discovery-back" onclick={backToChoice}><Icon name="back" />{t("discovery.back")}</button></div>
    {#if step === "prepare"}
      <form class="card stack" onsubmit={(e) => void check(e)}>
        <h2 id="titre-ouvrir" tabindex="-1">{t("discovery.step")}</h2>
        <p>{counted("discovery.chosen", chosen.size)}. {t("discovery.stepWhy")}</p>
        {#if gateways.length === 0}
          <p class="hint">{t("discovery.noGateway")}</p>
          {#if may(session, "gateways.manage")}
            <div class="actions"><a class="button secondary" href="#gateways/new">{t("title.gateways")}</a></div>
          {/if}
        {:else}
          <div class="field">
            <label for="discovery-group">{t("discovery.gateway")}</label>
            <select id="discovery-group" required bind:value={group}>
              {#each gateways as g (g)}<option value={g}>{g}</option>{/each}
            </select>
          </div>
          <div class="field">
            <label for="discovery-accounts">{t("discovery.accounts")}</label>
            <textarea
              id="discovery-accounts"
              class="mono"
              rows="2"
              autocapitalize="none"
              spellcheck="false"
              bind:value={accounts}
              aria-describedby="discovery-accounts-aide"
            ></textarea>
            <p id="discovery-accounts-aide" class="hint">{t("discovery.accountsHint")}</p>
          </div>
          {#if everyAccount.length > 0}
            <div class="field">
              <label for="discovery-suggest">{t("discovery.suggest")}</label>
              <select id="discovery-suggest" onchange={suggest}>
                <option value="">{t("discovery.suggestNone")}</option>
                {#each everyAccount as a (a.account)}<option value={a.account}>{a.display_name} ({a.account})</option>{/each}
              </select>
            </div>
          {/if}
          <div class="actions"><button type="submit">{t("discovery.check")}</button></div>
        {/if}
      </form>
    {:else}
      <h2 id="titre-lignes" tabindex="-1">{counted("discovery.lines", lines.filter((l) => l.problem === null).length)}</h2>
      <ImportLines bind:lines {session} {onFailure} />
    {/if}
  {/if}
</section>
