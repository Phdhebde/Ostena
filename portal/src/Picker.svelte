<script lang="ts" generics="T extends Choice">
  // Several to choose among many (ADR-0058): a search that the core
  // answers, and the list below it. Those chosen stay so whatever is
  // searched.
  import { onMount } from "svelte";
  import type { Choice, Find } from "./choices";
  import ChoiceFace from "./ChoiceFace.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import { Finding } from "./finding.svelte";
  import Icon from "./Icon.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    /** The texts `<texts>.title`, `.search`, `.chosen`, `.none`. */
    texts: "give.who" | "give.where";
    find: Find<T>;
    chosen: readonly T[];
    onChange: (chosen: T[]) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { texts, find, chosen, onChange, onFailure }: Props = $props();
  const uid = $props.id();
  const finding = new Finding<T>(() => find, (e) => onFailure(e));

  /** Those chosen only, to read them again. */
  let only = $state(false);
  const shown = $derived(only && chosen.length > 0 ? chosen : (finding.found ?? []));
  const has = (c: T) => chosen.some((x) => x.id === c.id);

  onMount(() => {
    void finding.load();
    return () => finding.stop();
  });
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
      <input
        id={`${uid}-search`}
        type="search"
        maxlength="64"
        autocomplete="off"
        placeholder={t(`${texts}.search` as Key)}
        bind:value={finding.search}
        oninput={(e) => {
          // A search is not a change of what is being given.
          e.stopPropagation();
          only = false;
          finding.typed();
        }}
      />
    </div>
  </div>
  {#if finding.error}<ErrorNote code={finding.error} />{/if}
  {#if finding.found === null}
    <p class="muted">{finding.error === null ? t("app.loading") : ""}</p>
  {:else if shown.length === 0}
    <p class="muted" role="status">{t(finding.search.trim() === "" ? (`${texts}.none` as Key) : "admin.noMatch")}</p>
  {:else}
    <ul class="picks">
      {#each shown as c (c.id)}
        <li>
          <label class="pick-one">
            <ChoiceFace choice={c} />
            <input
              type="checkbox"
              checked={has(c)}
              onchange={(e) => onChange(e.currentTarget.checked ? [...chosen, c] : chosen.filter((x) => x.id !== c.id))}
            />
          </label>
        </li>
      {/each}
    </ul>
    {#if finding.more && !only}<p class="hint">{t("finder.more")}</p>{/if}
  {/if}
</section>
