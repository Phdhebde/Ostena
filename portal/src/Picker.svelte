<script lang="ts" module>
  import type { IconName } from "./Icon.svelte";

  /** One thing to choose. */
  export interface Choice {
    id: string;
    name: string;
    hint: string;
    /** Drawn before it: an icon, or the initials of a person. */
    icon: IconName | null;
  }
</script>

<script lang="ts">
  // Several to choose among many: a search, and the list below it. Those
  // chosen stay so whatever is searched.
  import Icon from "./Icon.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { initialsOf } from "./people";
  import { plain } from "./targets";

  interface Props {
    /** The texts `<texts>.title`, `.search`, `.chosen`, `.none`. */
    texts: "give.who" | "give.where";
    choices: readonly Choice[];
    chosen: readonly string[];
    onChange: (chosen: string[]) => void;
  }
  let { texts, choices, chosen, onChange }: Props = $props();
  const uid = $props.id();

  /** More would not be read: the search is shorter. */
  const MOST = 60;
  let search = $state("");
  let only = $state(false);
  const words = $derived(plain(search.trim()).split(/\s+/));
  const found = $derived(
    choices.filter((c) => {
      const text = plain(`${c.name} ${c.hint}`);
      return (!only || chosen.includes(c.id)) && words.every((w) => text.includes(w));
    }),
  );
</script>

<section class="card picker" aria-labelledby={`${uid}-title`}>
  <div class="picker-head">
    <h2 id={`${uid}-title`}>{t(`${texts}.title` as Key)}</h2>
    {#if chosen.length > 0}
      <button type="button" class="link" aria-pressed={only} onclick={() => (only = !only)}>{counted(`${texts}.chosen`, chosen.length)}</button>
    {/if}
  </div>
  <div class="field">
    <label class="visually-hidden" for={`${uid}-search`}>{t(`${texts}.search` as Key)}</label>
    <div class="picker-search">
      <Icon name="search" />
      <input id={`${uid}-search`} type="search" maxlength="64" autocomplete="off" placeholder={t(`${texts}.search` as Key)} bind:value={search} />
    </div>
  </div>
  {#if found.length === 0}
    <p class="muted">{t(choices.length === 0 ? (`${texts}.none` as Key) : "admin.noMatch")}</p>
  {:else}
    <ul class="picks">
      {#each found.slice(0, MOST) as c (c.id)}
        <li>
          <label class="pick-one">
            {#if c.icon === null}
              <span class="face small" aria-hidden="true">{initialsOf(c.name)}</span>
            {:else}
              <span class="face small thing"><Icon name={c.icon} /></span>
            {/if}
            <span class="pick-text"><strong>{c.name}</strong><span class="muted">{c.hint}</span></span>
            <input
              type="checkbox"
              checked={chosen.includes(c.id)}
              onchange={(e) => onChange(e.currentTarget.checked ? [...chosen, c.id] : chosen.filter((x) => x !== c.id))}
            />
          </label>
        </li>
      {/each}
    </ul>
    {#if found.length > MOST}<p class="hint">{t("give.more", { count: found.length - MOST })}</p>{/if}
  {/if}
</section>
