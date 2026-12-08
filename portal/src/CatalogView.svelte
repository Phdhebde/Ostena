<script lang="ts">
  // The catalogue (ADR-0020, PR 16): the accounts the user may open now, as
  // the access decision point of the core decides them. A terminal opens in
  // one click from here, an RDP desktop too (ADR-0019), a VNC desktop
  // (ADR-0029), and a web application in a tab of its own, under its own
  // origin (ADR-0030); nothing is decided in the browser.
  import { onMount } from "svelte";
  import { DESKTOP_MAX, DESKTOP_MIN, catalog, requestAccess, requestNativeRdp, saveRdpFile } from "./api";
  import type {
    AccessGrant,
    AccessProtocol,
    Catalog,
    CatalogItem,
    Desktop,
    NativeRdpChannel,
    Protocol,
  } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    clientVersion: number | null;
    clientError: boolean;
    screenReader: boolean;
    setReader: (on: boolean) => void;
    /** An access granted; `desktop` for RDP, null for SSH and VNC. */
    onOpen: (grant: AccessGrant, desktop: Desktop | null) => void;
    /** A refusal: the code to show, or null when the session ended. */
    onFailure: (e: unknown) => string | null;
    /** An access whose window is closed: asked for instead (ADR-0031). */
    onRequest: (resource: string, account: string, protocol: Protocol) => void;
  }
  let { clientVersion, clientError, screenReader, setReader, onOpen, onFailure, onRequest }: Props = $props();

  let list = $state<Catalog | null>(null);
  let filter = $state("");
  let applied = $state("");
  let loading = $state(false);
  let error = $state<string | null>(null);
  let opening = $state<string | null>(null);
  let openError = $state<{ key: string; code: string } | null>(null);
  /** The launch URL of the last web application opened, by item: a link
   *  in case the browser kept the tab from opening. */
  let launched = $state<{ key: string; url: string } | null>(null);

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

  /** The desktop asked for RDP: the room the page gives it, in CSS
   *  pixels, within the bounds of the core (even width). */
  function desktopSize(): Desktop {
    const clamp = (v: number) => Math.max(DESKTOP_MIN, Math.min(DESKTOP_MAX, Math.floor(v)));
    return {
      width: clamp(document.documentElement.clientWidth - 48) & ~1,
      height: clamp(window.innerHeight - 160),
    };
  }

  async function open(item: CatalogItem, protocol: AccessProtocol) {
    if (opening !== null) {
      return;
    }
    opening = keyOf(item);
    openError = null;
    launched = null;
    try {
      if (protocol === "web") {
        const grant = await requestAccess(item.resource, item.account, "web");
        if (grant.launch === undefined || !grant.launch.startsWith("https://")) {
          throw new Error("launch");
        }
        // Another origin, no link back to the portal (noopener) and no
        // referrer: the application cannot reach this window.
        window.open(grant.launch, "_blank", "noopener,noreferrer");
        launched = { key: keyOf(item), url: grant.launch };
        return;
      }
      const desktop = protocol === "rdp" ? desktopSize() : null;
      onOpen(await requestAccess(item.resource, item.account, protocol, desktop), desktop);
    } catch (e) {
      const code = onFailure(e);
      if (code !== null) {
        openError = { key: keyOf(item), code };
      }
    } finally {
      opening = null;
    }
  }

  // The native RDP client (ADR-0028): the grant of the direct door, to
  // paste as password of `account#resource`, and, for a file, the signed
  // `.rdp` saved at once. A file of the RD Gateway carries the grant
  // itself: nothing to paste, the grant is not shown. The grant is
  // forgotten at its end of validity.
  let native = $state<{ key: string; grant: AccessGrant; channel: NativeRdpChannel } | null>(null);
  let copied = $state(false);
  const viaGateway = (grant: AccessGrant) => grant.rdp_file?.includes("\r\ngatewayaccesstoken:") ?? false;
  let forget: ReturnType<typeof setTimeout> | undefined;

  async function openNative(item: CatalogItem, channel: NativeRdpChannel) {
    if (opening !== null) {
      return;
    }
    opening = keyOf(item);
    openError = null;
    native = null;
    copied = false;
    try {
      const grant = await requestNativeRdp(item.resource, item.account, channel);
      if (channel === "rdp-file" && grant.rdp_file !== undefined) {
        saveRdpFile(`${item.resource}.rdp`, grant.rdp_file);
      }
      native = { key: keyOf(item), grant, channel };
      clearTimeout(forget);
      forget = setTimeout(
        () => {
          native = null;
        },
        Math.max(0, grant.expires_at * 1000 - Date.now()),
      );
    } catch (e) {
      const code = onFailure(e);
      if (code !== null) {
        openError = { key: keyOf(item), code };
      }
    } finally {
      opening = null;
    }
  }

  async function copyGrant() {
    if (native !== null) {
      await navigator.clipboard.writeText(native.grant.grant);
      copied = true;
    }
  }

  // The end of the authorisation: the latest of the protocols of the item.
  const until = (item: CatalogItem) => Math.max(...item.accesses.map((a) => a.valid_until));
</script>

{#snippet nativeRdp(item: CatalogItem)}
  <button
    type="button"
    class="secondary inline"
    disabled={opening !== null}
    aria-label={t("catalog.rdpDirectLabel", { account: item.account, resource: item.resource })}
    onclick={() => openNative(item, "rdp-direct")}>{t("catalog.rdpDirect")}</button
  >
  <button
    type="button"
    class="secondary inline"
    disabled={opening !== null}
    aria-label={t("catalog.rdpFileLabel", { account: item.account, resource: item.resource })}
    onclick={() => openNative(item, "rdp-file")}>{t("catalog.rdpFile")}</button
  >
{/snippet}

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
                      {#if a.window_closed}
                        <span class="native">{t("catalog.closed", { protocol: protocolName(a.protocol) })}</span>
                        <button
                          type="button"
                          class="secondary inline"
                          aria-label={t("catalog.requestLabel", {
                            protocol: protocolName(a.protocol),
                            account: item.account,
                            resource: item.resource,
                          })}
                          onclick={() => onRequest(item.resource, item.account, a.protocol)}
                          >{t("catalog.request")}</button
                        >
                      {:else if a.browser && a.protocol === "ssh"}
                        <button
                          type="button"
                          class="inline"
                          disabled={clientVersion === null || opening !== null}
                          aria-label={t("catalog.openLabel", {
                            account: item.account,
                            resource: item.resource,
                          })}
                          aria-describedby={openError?.key === keyOf(item) ? `erreur-${keyOf(item)}` : undefined}
                          onclick={() => open(item, "ssh")}>{t("catalog.open.ssh")}</button
                        >
                      {:else if a.browser && a.protocol === "rdp"}
                        <button
                          type="button"
                          class="inline"
                          disabled={clientVersion === null || opening !== null}
                          aria-label={t("catalog.openRdpLabel", {
                            account: item.account,
                            resource: item.resource,
                          })}
                          aria-describedby={openError?.key === keyOf(item) ? `erreur-${keyOf(item)}` : undefined}
                          onclick={() => open(item, "rdp")}>{t("catalog.open.rdp")}</button
                        >
                        {@render nativeRdp(item)}
                      {:else if a.browser && a.protocol === "vnc"}
                        <button
                          type="button"
                          class="inline"
                          disabled={clientVersion === null || opening !== null}
                          aria-label={t("catalog.openVncLabel", {
                            account: item.account,
                            resource: item.resource,
                          })}
                          aria-describedby={openError?.key === keyOf(item) ? `erreur-${keyOf(item)}` : undefined}
                          onclick={() => open(item, "vnc")}>{t("catalog.open.vnc")}</button
                        >
                      {:else if a.browser && a.protocol === "web"}
                        <button
                          type="button"
                          class="inline"
                          disabled={opening !== null}
                          aria-label={t("catalog.openWebLabel", {
                            account: item.account,
                            resource: item.resource,
                          })}
                          aria-describedby={openError?.key === keyOf(item) ? `erreur-${keyOf(item)}` : undefined}
                          onclick={() => open(item, "web")}>{t("catalog.open.web")}</button
                        >
                      {:else if a.protocol === "rdp"}
                        {@render nativeRdp(item)}
                      {:else}
                        <span class="native">{t("catalog.native", { protocol: protocolName(a.protocol) })}</span>
                      {/if}
                    </li>
                  {/each}
                </ul>
                {#if launched?.key === keyOf(item)}
                  <p class="hint" role="status">
                    {t("catalog.webOpened")}
                    <a href={launched.url} target="_blank" rel="noopener noreferrer">{t("catalog.webLink")}</a>
                  </p>
                {/if}
                {#if native !== null && native.key === keyOf(item)}
                  <div class="native-grant" role="status">
                    {#if native.channel === "rdp-file"}
                      <p>{t("catalog.rdpFileSaved", { file: `${item.resource}.rdp` })}</p>
                    {/if}
                    {#if viaGateway(native.grant)}
                      <p>{t("catalog.rdpGateway", { until: formatDate(native.grant.expires_at) })}</p>
                    {:else}
                      <p>
                        {t("catalog.rdpUser")} <code class="mono">{native.grant.account}#{native.grant.resource}</code>
                      </p>
                      <label for={`grant-${keyOf(item)}`}>
                        {t("catalog.rdpGrant", { until: formatDate(native.grant.expires_at) })}
                      </label>
                      <input
                        id={`grant-${keyOf(item)}`}
                        class="mono"
                        type="text"
                        readonly
                        autocomplete="off"
                        spellcheck="false"
                        value={native.grant.grant}
                        onfocus={(e) => e.currentTarget.select()}
                      />
                      <button type="button" class="secondary inline" onclick={copyGrant}>
                        {copied ? t("catalog.rdpCopied") : t("catalog.rdpCopy")}
                      </button>
                    {/if}
                  </div>
                {/if}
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
