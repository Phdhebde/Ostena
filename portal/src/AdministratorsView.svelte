<script lang="ts">
  // Who may manage what in Ostena, on what, until when (ADR-0057), and the
  // ready-made roles to give.
  import { onMount } from "svelte";
  import { people } from "./api";
  import type { PersonItem } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Pages from "./Pages.svelte";
  import { PRESET_NAMES } from "./administration";
  import { namesOf, placesOf, untilOf } from "./administration-words";
  import { t } from "./i18n.svelte";
  import { SIZES, pagesIn } from "./pages";
  import { initialsOf } from "./people";

  interface Props {
    /** What was just done, told once. */
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { said, onSaid, onFailure }: Props = $props();

  let search = $state("");
  let page = $state(1);
  let size = $state(SIZES[0] ?? 25);
  let list = $state.raw<PersonItem[] | null>(null);
  let total = $state(0);
  let error = $state<string | null>(null);
  let timer: number | undefined;
  let asked = 0;

  async function load() {
    asked += 1;
    const mine = asked;
    try {
      const answer = await people.list(search.trim(), "roles", (page - 1) * size, size);
      if (mine !== asked) {
        return;
      }
      if (answer.people.length === 0 && page > 1) {
        page = pagesIn(answer.total, size);
        void load();
        return;
      }
      list = answer.people;
      total = answer.total;
      error = null;
    } catch (e) {
      if (mine === asked) {
        error = onFailure(e);
      }
    }
  }
  function typed() {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      page = 1;
      void load();
    }, 250);
  }
  onMount(() => {
    void load();
    return () => {
      window.clearTimeout(timer);
      onSaid("");
    };
  });
</script>

<section class="stack" aria-labelledby="titre-administrators">
  <div class="heading">
    <div class="titled">
      <h1 id="titre-administrators" tabindex="-1">{t("title.administrators")}</h1>
      <p class="muted">{t("administer.intro")}</p>
    </div>
    <a class="button" href="#administrators/new"><Icon name="plus" />{t("administer.give")}</a>
  </div>
  <p id="administrators-result" class={said === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{said}</p>
  {#if error}<ErrorNote code={error} />{/if}
  {#if total > size || search !== ""}
    <div class="search">
      <label class="visually-hidden" for="administrators-search">{t("administer.search")}</label>
      <Icon name="search" />
      <input id="administrators-search" type="search" maxlength="64" placeholder={t("administer.search")} bind:value={search} oninput={typed} />
    </div>
  {/if}
  {#if list === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if list.length === 0}
    <p class="lead">{t("admin.noMatch")}</p>
  {:else}
    <div class="card list-card">
      <table class="list-table">
        <thead>
          <tr>
            <th scope="col">{t("administer.column.who")}</th>
            <th scope="col">{t("administer.column.can")}</th>
            <th scope="col" class="wide-only">{t("administer.column.on")}</th>
            <th scope="col" class="wide-only">{t("administer.column.until")}</th>
            <th scope="col"><span class="visually-hidden">{t("administer.edit")}</span></th>
          </tr>
        </thead>
        <tbody>
          {#each list as p (p.id)}
            {@const grants = p.administration ?? []}
            <tr>
              <th scope="row">
                <a class="list-go" href={`#people/${p.id}:roles`}>
                  <span class={`face small ${p.state === "disabled" ? "off" : ""}`} aria-hidden="true">{initialsOf(p.display_name)}</span>
                  <span class="list-name"><strong>{p.display_name}</strong> <span class="mono muted">{p.name}</span></span>
                </a>
              </th>
              <td>{namesOf(grants)}</td>
              <td class="wide-only">{placesOf(grants)}</td>
              <td class="wide-only">{untilOf(grants)}</td>
              <td class="last">
                <a class="button secondary" href={`#administrators/${p.id}`} aria-label={t("administer.editLabel", { name: p.display_name })}
                  >{t("administer.edit")}</a
                >
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <Pages
      {page}
      {size}
      {total}
      label={t("administer.pages")}
      onPage={(n) => {
        page = n;
        void load();
      }}
      onSize={(n) => {
        size = n;
        page = 1;
        void load();
      }}
    />
  {/if}

  <section class="stack" aria-labelledby="titre-roles-prets">
    <div class="titled">
      <h2 id="titre-roles-prets">{t("administer.ready")}</h2>
      <p class="muted">{t("administer.readyHint")}</p>
    </div>
    <ul class="presets">
      {#each PRESET_NAMES as p (p)}
        <li>
          <a class="card preset" href={`#administrators/new:${p}`}><strong>{t(`preset.${p}`)}</strong><span class="muted">{t(`preset.${p}.why`)}</span></a>
        </li>
      {/each}
    </ul>
  </section>
</section>
