<script lang="ts">
  // The breadcrumb of the administration: the part of the menu, the entry,
  // then what was opened from it. The dashboard is the top: it has none.
  import { entriesOf, nameKey, partOf, pathOf } from "./admin-nav";
  import type { AdminView } from "./admin-nav";
  import type { SessionInfo } from "./api";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { trail } from "./trail.svelte";

  let { shown, session }: { shown: AdminView; session: SessionInfo } = $props();

  interface Step {
    name: string;
    /** None for a part of the menu, which is not a page. */
    href?: string;
  }
  const entries = $derived(entriesOf(session));
  const part = $derived(partOf(shown));
  const steps = $derived.by(() => {
    const all: Step[] = [{ name: t("title.admin"), href: `#${entries[0]?.view ?? shown}` }];
    if (part !== null) {
      all.push({ name: t(`nav.part.${part}` as Key) });
    }
    for (const view of pathOf(shown, entries)) {
      all.push({ name: t(nameKey(view) as Key), href: `#${view}` });
    }
    const here = trail.here;
    if (here?.under?.name != null) {
      all.push({ name: here.under.name, href: `#${shown}/${encodeURIComponent(here.under.page)}` });
    }
    if (here?.name != null) {
      all.push({ name: here.name });
    }
    return all;
  });
  /** Its name is still to be read: the last step is not this page yet. */
  const unnamed = $derived(trail.here !== null && trail.here.name === null);
</script>

{#if part !== null}
  <nav class="trail" aria-label={t("nav.trail")}>
    <ol>
      {#each steps as step, i (i)}
        <li>
          {#if i === steps.length - 1 && !unnamed}
            <span aria-current="page">{step.name}</span>
          {:else if step.href !== undefined}
            <a href={step.href}>{step.name}</a>
          {:else}
            <span>{step.name}</span>
          {/if}
        </li>
      {/each}
    </ol>
  </nav>
{/if}
