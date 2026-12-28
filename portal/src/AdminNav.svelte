<script lang="ts">
  // The menu of the administration, at the left of its pages. On a small
  // screen, it folds behind a button that says which page this is.
  import Icon from "./Icon.svelte";
  import { entryOf } from "./admin-nav";
  import type { Entry, Part } from "./admin-nav";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  let { shown, entries, counts }: { shown: string; entries: Entry[]; counts: Record<string, number> } = $props();
  const PARTS: readonly (Part | null)[] = [null, "people", "access", "machines", "follow"];
  let current = $derived(entryOf(shown, entries));
  let open = $state(false);
  const nameOf = (view: string) => t((view === "admin" ? "admin.resources" : `title.${view}`) as Key);
  $effect(() => {
    // Folded again once somewhere else.
    if (shown !== "") {
      open = false;
    }
  });
</script>

<nav class={`side ${open ? "open" : ""}`} aria-label={t("title.admin")}>
  <button type="button" class="side-toggle" aria-expanded={open} onclick={() => (open = !open)}>
    <Icon name="menu" />{t("nav.menu")}<span class="muted">{nameOf(current)}</span>
  </button>
  <div class="side-parts">
    {#each PARTS as part (part)}
      {@const inside = entries.filter((e) => e.part === part)}
      {#if inside.length > 0}
        <div class="side-part">
          {#if part !== null}<p id={`menu-${part}`}>{t(`nav.part.${part}` as Key)}</p>{/if}
          <ul aria-labelledby={part === null ? undefined : `menu-${part}`}>
            {#each inside as e (e.view)}
              {@const count = counts[e.view] ?? 0}
              <li>
                <a href={`#${e.view}`} aria-current={current === e.view ? "page" : undefined}>
                  <Icon name={e.icon} /><span class="side-name">{nameOf(e.view)}</span>
                  {#if count > 0}<span class="badge">{count}<span class="visually-hidden">&nbsp;{t("nav.waiting")}</span></span>{/if}
                </a>
              </li>
            {/each}
          </ul>
        </div>
      {/if}
    {/each}
  </div>
</nav>
