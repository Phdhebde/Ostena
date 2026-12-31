<script lang="ts">
  // The menu of the administration, at the left of its pages. A long one
  // shows one part at a time, the one of the page first. On a small screen,
  // it folds behind a button that says which page this is.
  import Icon from "./Icon.svelte";
  import { PARTS, entryOf, folds, nameKey } from "./admin-nav";
  import type { Entry, Part } from "./admin-nav";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  let { shown, entries, counts }: { shown: string; entries: Entry[]; counts: Record<string, number> } = $props();
  let current = $derived(entryOf(shown, entries));
  let folded = $derived(folds(entries));
  let open = $state(false);
  /** The part unfolded; the one of the page again once somewhere else. */
  let unfolded = $derived<Part | null>(entries.find((e) => e.view === current)?.part ?? null);
  const nameOf = (view: string) => t(nameKey(view) as Key);
  const countOf = (inside: Entry[]) => inside.reduce((sum, e) => sum + (counts[e.view] ?? 0), 0);
  $effect(() => {
    // Folded again once somewhere else.
    if (shown !== "") {
      open = false;
    }
  });
</script>

{#snippet badge(count: number)}
  {#if count > 0}<span class="badge">{count}<span class="visually-hidden">&nbsp;{t("nav.waiting")}</span></span>{/if}
{/snippet}

<nav class={`side ${open ? "open" : ""}`} aria-label={t("title.admin")}>
  <button type="button" class="side-toggle" aria-expanded={open} onclick={() => (open = !open)}>
    <Icon name="menu" />{t("nav.menu")}<span class="muted">{nameOf(current)}</span>
  </button>
  <div class={`side-parts ${folded ? "folds" : ""}`}>
    {#each [null, ...PARTS] as part (part)}
      {@const inside = entries.filter((e) => e.part === part)}
      {@const shut = folded && part !== null && unfolded !== part}
      {#if inside.length > 0}
        <div class="side-part">
          {#if part !== null && folded}
            <button type="button" aria-expanded={!shut} aria-controls={`part-${part}`} onclick={() => (unfolded = shut ? part : null)}>
              <span class="side-name" id={`menu-${part}`}>{t(`nav.part.${part}` as Key)}</span>
              {#if shut}{@render badge(countOf(inside))}{/if}
              <Icon name="chevron" />
            </button>
          {:else if part !== null}
            <p id={`menu-${part}`}>{t(`nav.part.${part}` as Key)}</p>
          {/if}
          <ul id={part === null ? undefined : `part-${part}`} aria-labelledby={part === null ? undefined : `menu-${part}`} hidden={shut}>
            {#each inside as e (e.view)}
              <li>
                <a href={`#${e.view}`} aria-current={current === e.view ? "page" : undefined}>
                  <Icon name={e.icon} /><span class="side-name">{nameOf(e.view)}</span>
                  {@render badge(counts[e.view] ?? 0)}
                </a>
              </li>
            {/each}
          </ul>
        </div>
      {/if}
    {/each}
  </div>
</nav>
