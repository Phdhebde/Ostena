<script lang="ts">
  // The people (ADR-0052), for the role admin: who they are, where they may
  // go, what they administer. A person opens their page.
  import { onMount } from "svelte";
  import { people } from "./api";
  import type { PeopleFilter, PersonItem } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Segmented from "./Segmented.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { ROLES, initialsOf } from "./people";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  const FILTERS: readonly PeopleFilter[] = ["all", "roles", "invited", "disabled"];
  let search = $state("");
  let filter = $state<PeopleFilter>("all");
  let list = $state.raw<PersonItem[] | null>(null);
  let truncated = $state(false);
  let error = $state<string | null>(null);
  let timer: number | undefined;
  let asked = 0;

  async function load() {
    asked += 1;
    const mine = asked;
    try {
      const answer = await people.list(search.trim(), filter);
      // Only the answer to what is on the page.
      if (mine === asked) {
        list = answer.people;
        truncated = answer.truncated;
        error = null;
      }
    } catch (e) {
      if (mine === asked) {
        error = onFailure(e);
      }
    }
  }
  function typed() {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => void load(), 250);
  }
  onMount(() => {
    void load();
    return () => window.clearTimeout(timer);
  });

  const rolesOf = (p: PersonItem) =>
    ROLES.filter((r) => p.roles.includes(r))
      .map((r) => t(`role.${r}.short` as Key))
      .join(", ");
</script>

<section class="stack" aria-labelledby="titre-people">
  <div class="heading">
    <h1 id="titre-people" tabindex="-1">{t("title.people")}</h1>
    <a class="button" href="#people/new"><Icon name="plus" />{t("people.invite")}</a>
  </div>
  <div class="search">
    <label class="visually-hidden" for="people-search">{t("people.search")}</label>
    <Icon name="search" />
    <input
      id="people-search"
      type="search"
      maxlength="64"
      placeholder={t("people.searchHint")}
      bind:value={search}
      oninput={typed}
    />
  </div>
  <div class="heading">
    <Segmented
      legend={t("people.show")}
      name="people-filter"
      value={filter}
      options={FILTERS.map((f) => ({ value: f, label: t(`people.filter.${f}` as Key) }))}
      onChange={(f) => {
        filter = f;
        void load();
      }}
    />
    <a class="button secondary" href="#teams">{t("people.toGroups")}</a>
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  <p class="visually-hidden" role="status">{list === null ? "" : counted("people.found", list.length)}</p>
  {#if list === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if list.length === 0}
    <p class="lead">{t(search.trim() === "" && filter === "all" ? "people.none" : "admin.noMatch")}</p>
  {:else}
    <ul class="lines people-list">
      {#each list as p (p.id)}
        <li>
          <a class="line line-go" href={`#people/${p.id}`}>
            <span class={`face ${p.state === "disabled" ? "off" : ""}`} aria-hidden="true">{initialsOf(p.display_name)}</span>
            <span class="line-text">
              <span class="line-name">{p.display_name}</span>
              <span class="mono muted">{p.name}</span>
            </span>
            <span class="line-text">
              <span>{counted("people.destinations", p.destinations)}</span>
              <span class="muted">{p.groups.join(", ")}</span>
            </span>
            <span class="line-text">
              {#if p.state === "disabled"}
                <span class="chip">{t("people.disabled")}</span>
              {:else if p.invited_until !== undefined && !p.ready}
                <span class="chip wait"><Icon name="clock" />{t("people.invited")}</span>
              {:else if !p.ready}
                <span class="chip wait">{t("people.notReady")}</span>
              {/if}
              {#if p.roles.length > 0}<span class="muted">{rolesOf(p)}</span>{/if}
            </span>
          </a>
        </li>
      {/each}
    </ul>
    {#if truncated}<p class="hint">{t("people.truncated")}</p>{/if}
  {/if}
</section>
