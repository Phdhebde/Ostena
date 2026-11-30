<script lang="ts">
  // The catalogue (ADR-0020, PR 16): the accounts the user may open now, as
  // the access decision point of the core decides them. A terminal opens in
  // one click from here; nothing is decided in the browser.
  import { onMount } from "svelte";
  import { catalog, requestAccess } from "./api";
  import type { AccessGrant, Catalog, CatalogItem, Protocol } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    clientVersion: number | null;
    clientError: boolean;
    screenReader: boolean;
    setReader: (on: boolean) => void;
    onOpen: (grant: AccessGrant) => void;
    /** A refusal: the code to show, or null when the session ended. */
    onFailure: (e: unknown) => string | null;
  }
  let { clientVersion, clientError, screenReader, setReader, onOpen, onFailure }: Props = $props();

  let list = $state<Catalog | null>(null);
  let filter = $state("");
  let applied = $state("");
  let loading = $state(false);
  let error = $state<string | null>(null);
  let opening = $state<string | null>(null);
  let openError = $state<{ key: string; code: string } | null>(null);

  async function load() {
    loading = true;
    error = null;
    try {
      list = await catalog(applied);
    } catch (e) {
      error = onFailure(e);
    } finally {
      loading = false;
    }
  }

  onMount(load);

  function search(event: SubmitEvent) {
    event.preventDefault();
    applied = filter.trim();
    void load();
  }

  const keyOf = (item: CatalogItem) => `${item.account}@${item.resource}`;
  const protocolName = (p: Protocol) => t(`protocol.${p}` as Key);

  async function open(item: CatalogItem) {
    if (opening !== null) {
      return;
    }
    opening = keyOf(item);
    openError = null;
    try {
      onOpen(await requestAccess(item.resource, item.account));
    } catch (e) {
      const code = onFailure(e);
      if (code !== null) {
        openError = { key: keyOf(item), code };
      }
    } finally {
      opening = null;
    }
  }

  // The end of the authorisation: the latest of the protocols of the item.
  const until = (item: CatalogItem) => Math.max(...item.accesses.map((a) => a.valid_until));
</script>

<section class="page" aria-labelledby="titre-catalog">
  <h1 id="titre-catalog" tabindex="-1">{t("catalog.title")}</h1>
  <p>{t("catalog.intro")}</p>
  <p class="status" role="status">
    {#if clientVersion !== null}
      {t("client.ready", { version: clientVersion })}
    {:else if clientError}
      {t("client.unavailable")} <span class="code">(PORTAL-E002)</span>
    {:else}
      {t("client.loading")}
    {/if}
  </p>

  <form class="toolbar" role="search" onsubmit={search}>
    <div class="field">
      <label for="catalog-filter">{t("catalog.filter")}</label>
      <input
        id="catalog-filter"
        type="search"
        maxlength="64"
        autocapitalize="none"
        spellcheck="false"
        bind:value={filter}
        aria-describedby="catalog-filter-aide"
      />
      <p id="catalog-filter-aide" class="hint">{t("catalog.filterHint")}</p>
    </div>
    <button type="submit" class="inline" disabled={loading}>{t("catalog.search")}</button>
  </form>
  <div class="field check">
    <input
      id="screen-reader"
      type="checkbox"
      checked={screenReader}
      onchange={(e) => setReader(e.currentTarget.checked)}
    />
    <label for="screen-reader">{t("catalog.screenReader")}</label>
  </div>

  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}
  {#if list === null}
    <p class="status">{loading ? t("catalog.loading") : ""}</p>
  {:else if list.items.length === 0}
    <p class="empty">{applied === "" ? t("catalog.empty") : t("catalog.emptyFilter")}</p>
  {:else}
    <div class="table-wrap">
      <table>
        <caption>{t("catalog.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("catalog.resource")}</th>
            <th scope="col">{t("catalog.account")}</th>
            <th scope="col">{t("catalog.accesses")}</th>
            <th scope="col">{t("catalog.until")}</th>
          </tr>
        </thead>
        <tbody>
          {#each list.items as item (keyOf(item))}
            <tr>
              <th scope="row" class="mono">{item.resource}</th>
              <td class="mono">{item.account}</td>
              <td>
                <ul class="accesses">
                  {#each item.accesses as a (a.protocol)}
                    <li>
                      {#if a.browser && a.protocol === "ssh"}
                        <button
                          type="button"
                          class="inline"
                          disabled={clientVersion === null || opening !== null}
                          aria-label={t("catalog.openLabel", {
                            account: item.account,
                            resource: item.resource,
                          })}
                          aria-describedby={openError?.key === keyOf(item) ? `erreur-${keyOf(item)}` : undefined}
                          onclick={() => open(item)}>{t("catalog.open.ssh")}</button
                        >
                      {:else}
                        <span class="native">{t("catalog.native", { protocol: protocolName(a.protocol) })}</span>
                      {/if}
                    </li>
                  {/each}
                </ul>
                {#if openError?.key === keyOf(item)}
                  <p id={`erreur-${keyOf(item)}`} class="error" role="alert">
                    {refusalMessage(openError.code)} <span class="code">({openError.code})</span>
                  </p>
                {/if}
              </td>
              <td>{formatDate(until(item))}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <p class="status">{t("catalog.count", { count: list.items.length })}</p>
    {#if list.truncated}
      <p class="hint">{t("catalog.truncated")}</p>
    {/if}
  {/if}
  <button type="button" class="secondary inline" onclick={load} disabled={loading}>
    {t("catalog.refresh")}
  </button>
</section>
