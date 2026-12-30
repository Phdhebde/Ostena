<script lang="ts">
  // The destinations (ADR-0054), the disabled ones included: where each is,
  // what it opens, through which gateway.
  import { onMount, untrack } from "svelte";
  import { may } from "./admin-nav";
  import { destinations } from "./api";
  import type { Destination, DestinationsFilter, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import ListPages from "./ListPages.svelte";
  import Segmented from "./Segmented.svelte";
  import { draftOf } from "./destinations";
  import { counted, t } from "./i18n.svelte";
  import { Listing } from "./listing.svelte";

  interface Props {
    /** The filter that the address asks for. */
    first: DestinationsFilter;
    session: SessionInfo;
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { first, session, said, onSaid, onFailure }: Props = $props();
  let filter = $state(untrack(() => first));
  let groups = $state.raw<string[]>([]);
  const list = new Listing<Destination>(
    async (part) => {
      const found = await destinations.list(part, filter);
      groups = found.groups;
      return { items: found.destinations, total: found.total };
    },
    (e) => onFailure(e),
  );
  onMount(() => {
    void list.load();
    return () => {
      list.stop();
      onSaid("");
    };
  });

  const labelOf = (d: Destination) => d.settings.display_name ?? d.name;
  const servedBy = (d: Destination) =>
    draftOf(d.settings)
      .serves.map((p) => t(`protocol.${p}`))
      .join(", ");
</script>

<section class="stack" aria-labelledby="titre-admin">
  <div class="heading">
    <h1 id="titre-admin" tabindex="-1">{t("admin.resources")}</h1>
    {#if may(session, "machines.change")}
      <div class="actions">
        <a class="button secondary" href="#admin/discovery"><Icon name="search" />{t("discovery.go")}</a>
        <a class="button secondary" href="#admin/import"><Icon name="down" />{t("destinations.import")}</a>
        <a class="button" href="#admin/new"><Icon name="plus" />{t("admin.addResource")}</a>
      </div>
    {/if}
  </div>
  <p id="admin-result" class={said === "" ? "visually-hidden" : "good"} role="status">{said}</p>
  <p class="lead">{t("destinations.intro")} <a href="#groups">{t("destinations.toGroups")}</a></p>
  <div class="search">
    <label class="visually-hidden" for="admin-search">{t("destinations.search")}</label>
    <Icon name="search" />
    <input id="admin-search" type="search" maxlength="64" placeholder={t("destinations.search")} bind:value={list.search} oninput={() => list.typed()} />
  </div>
  <Segmented
    legend={t("people.show")}
    name="destinations-filter"
    value={filter}
    options={(["all", "on", "bare", "vault", "off"] as const).map((f) => ({ value: f, label: t(`destinations.filter.${f}`) }))}
    onChange={(f) => {
      filter = f;
      void list.restart();
    }}
  />
  {#if list.error}<ErrorNote code={list.error} />{/if}
  <p class="visually-hidden" role="status">{list.items === null ? "" : counted("destinations.found", list.total)}</p>
  {#if list.items === null}
    <p class="muted">{list.error === null ? t("app.loading") : ""}</p>
  {:else if list.items.length === 0 && list.search.trim() === "" && filter === "all"}
    <p class="card soft">{t(groups.length === 0 ? "destinations.noneNorGateway" : "destinations.none")}</p>
  {:else if list.items.length === 0}
    <p class="lead">{t("admin.noMatch")}</p>
  {:else}
        <ul class="lines destinations-list">
          {#each list.items as d (d.id)}
            <li>
              <a class="line line-go" href={`#admin/${d.id}`}>
                <span class="line-text">
                  <span class="line-name">{labelOf(d)}</span>
                  <span class="mono muted">{d.name}</span>
                </span>
                <span class="line-text">
                  <span class="mono">{d.settings.host}</span>
                  <span class="muted small">{t("destinations.through", { name: d.settings.group })}</span>
                </span>
                <span class="muted served">{d.federated ? t("destinations.federated") : servedBy(d)}</span>
                {#if d.disabled_at !== undefined}
                  <span class="chip bad">{t("destinations.off")}</span>
                {:else if !d.accounts.some((a) => a.disabled !== true)}
                  <span class="chip wait">{t("destinations.noAccount")}</span>
                {/if}
              </a>
            </li>
          {/each}
        </ul>
    <ListPages {list} label={t("destinations.pages")} />
  {/if}
</section>
