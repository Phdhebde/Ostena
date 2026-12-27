<script lang="ts">
  // The destinations (ADR-0054), the disabled ones included: where each is,
  // what it opens, through which gateway.
  import { onMount } from "svelte";
  import { may } from "./admin-nav";
  import { destinations } from "./api";
  import type { Destination, DestinationList, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Paged from "./Paged.svelte";
  import Segmented from "./Segmented.svelte";
  import { draftOf } from "./destinations";
  import { counted, t } from "./i18n.svelte";
  import { plain } from "./targets";

  interface Props {
    session: SessionInfo;
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, said, onSaid, onFailure }: Props = $props();
  let list = $state.raw<DestinationList | null>(null);
  let error = $state<string | null>(null);
  let query = $state("");
  let filter = $state<"all" | "on" | "off">("all");

  onMount(() => {
    destinations
      .list()
      .then((l) => (list = l))
      .catch((e: unknown) => (error = onFailure(e)));
    return () => onSaid("");
  });

  const labelOf = (d: Destination) => d.settings.display_name ?? d.name;
  const words = $derived(plain(query.trim()).split(/\s+/));
  const shown = $derived(
    (list?.destinations ?? []).filter((d) => {
      const { host, group, web } = d.settings;
      const text = plain(`${labelOf(d)} ${d.name} ${host} ${group} ${web?.origins.join(" ") ?? ""}`);
      return (filter === "all" || (filter === "off") === (d.disabled_at !== undefined)) && words.every((w) => text.includes(w));
    }),
  );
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
    <input id="admin-search" type="search" maxlength="64" placeholder={t("destinations.search")} bind:value={query} />
  </div>
  <Segmented
    legend={t("people.show")}
    name="destinations-filter"
    value={filter}
    options={(["all", "on", "off"] as const).map((f) => ({ value: f, label: t(`destinations.filter.${f}`) }))}
    onChange={(f) => (filter = f)}
  />
  {#if error}<ErrorNote code={error} />{/if}
  <p class="visually-hidden" role="status">{list === null ? "" : counted("destinations.found", shown.length)}</p>
  {#if list === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if list.destinations.length === 0}
    <p class="card soft">{t(list.groups.length === 0 ? "destinations.noneNorGateway" : "destinations.none")}</p>
  {:else if shown.length === 0}
    <p class="lead">{t("admin.noMatch")}</p>
  {:else}
    <Paged items={shown} label={t("destinations.pages")}>
      {#snippet children(part)}
        <ul class="lines destinations-list">
          {#each part as d (d.id)}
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
      {/snippet}
    </Paged>
    {#if list.truncated}<p class="hint">{t("destinations.truncated")}</p>{/if}
  {/if}
</section>
