<script lang="ts">
  // Who receives a role: found by the core, however many there are.
  import { onMount } from "svelte";
  import { people } from "./api";
  import type { PersonItem } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Here from "./Here.svelte";
  import Icon from "./Icon.svelte";
  import type { Preset } from "./administration";
  import { namesOf } from "./administration-words";
  import { counted, t } from "./i18n.svelte";
  import { initialsOf } from "./people";

  interface Props {
    /** The ready-made role already chosen. */
    preset: Preset | null;
    onFailure: (e: unknown) => string | null;
  }
  let { preset, onFailure }: Props = $props();

  const MOST = 25;
  let search = $state("");
  let found = $state.raw<PersonItem[] | null>(null);
  let total = $state(0);
  let error = $state<string | null>(null);
  let timer: number | undefined;
  let asked = 0;

  async function load() {
    asked += 1;
    const mine = asked;
    try {
      const answer = await people.list(search.trim(), "all", 0, MOST);
      if (mine === asked) {
        found = answer.people.filter((p) => p.state === "active");
        total = answer.total;
        error = null;
      }
    } catch (e) {
      if (mine === asked) {
        error = onFailure(e);
      }
    }
  }
  onMount(() => {
    void load();
    return () => window.clearTimeout(timer);
  });
</script>

<section class="narrow" aria-labelledby="titre-administrators">
  <Here name={preset === null ? t("administer.whoTitle") : t("administer.whoPreset", { role: t(`preset.${preset}`) })} />
  <h1 id="titre-administrators" tabindex="-1">
    {preset === null ? t("administer.whoTitle") : t("administer.whoPreset", { role: t(`preset.${preset}`) })}
  </h1>
  <div class="search">
    <label class="visually-hidden" for="administrator-search">{t("administer.whoSearch")}</label>
    <Icon name="search" />
    <input
      id="administrator-search"
      type="search"
      maxlength="64"
      autocomplete="off"
      placeholder={t("administer.whoSearch")}
      bind:value={search}
      oninput={() => {
        window.clearTimeout(timer);
        timer = window.setTimeout(() => void load(), 250);
      }}
    />
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  <p class="muted" role="status">{found === null ? "" : counted("people.found", total)}</p>
  {#if found !== null && found.length > 0}
    <ul class="lines">
      {#each found as p (p.id)}
        <li>
          <a class="line line-go" href={`#administrators/${p.id}${preset === null ? "" : `:${preset}`}`}>
            <span class="face small" aria-hidden="true">{initialsOf(p.display_name)}</span>
            <span class="line-text">
              <span class="line-name">{p.display_name}</span>
              <span class="muted small"><span class="mono">{p.name}</span>{(p.administration ?? []).length > 0 ? `, ${namesOf(p.administration ?? [], 2)}` : ""}</span>
            </span>
          </a>
        </li>
      {/each}
    </ul>
    {#if total > MOST}<p class="hint">{t("administer.whoMore")}</p>{/if}
  {/if}
</section>
