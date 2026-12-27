<script lang="ts" module>
  import type { IconName } from "./Icon.svelte";

  /** What waits for the user, and the page that answers it. */
  export interface News {
    view: string;
    icon: IconName;
    /** `<key>.one` and `<key>.other`, then `<key>.why`. */
    key: string;
    count: number;
  }
</script>

<script lang="ts">
  // The bell of the header: the only place that says something waits. It
  // never covers the page by itself.
  import Icon from "./Icon.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  let { news, answers }: { news: News[]; answers: string[] } = $props();
  let open = $state(false);
  let zone = $state<HTMLElement | null>(null);
  let button = $state<HTMLButtonElement | null>(null);
  // Things to do, not the units inside: twelve accesses are one task.
  let count = $derived(news.length + answers.length);

  function outside(event: Event) {
    if (open && zone !== null && !zone.contains(event.target as Node)) {
      open = false;
    }
  }
  function key(event: KeyboardEvent) {
    if (open && event.key === "Escape") {
      open = false;
      button?.focus();
    }
  }
</script>

<svelte:window onpointerdown={outside} onfocusin={outside} onkeydown={key} onhashchange={() => (open = false)} />

<div class="bell" bind:this={zone}>
  <button
    type="button"
    class="round"
    bind:this={button}
    aria-expanded={open}
    aria-label={count === 0 ? t("bell.none") : counted("bell.label", count)}
    onclick={() => (open = !open)}
  >
    <Icon name="bell" />{#if count > 0}<span class="badge" aria-hidden="true">{count}</span>{/if}
  </button>
  {#if open}
    <section class="bell-panel" aria-label={t("bell.title")}>
      <h2>{count === 0 ? t("bell.quiet") : t("bell.title")}</h2>
      {#if count === 0}
        <p class="muted">{t("bell.quietWhy")}</p>
      {:else}
        <ul>
          {#each news as n (n.view)}
            <li>
              <a href={`#${n.view}`} onclick={() => (open = false)}>
                <Icon name={n.icon} />
                <span><strong>{counted(n.key, n.count)}</strong><span class="muted">{t(`${n.key}.why` as Key)}</span></span>
              </a>
            </li>
          {/each}
          {#each answers as text, i (i)}
            <li>
              <a href="#requests" onclick={() => (open = false)}>
                <Icon name="inbox" /><span><strong>{text}</strong><span class="muted">{t("bell.answer")}</span></span>
              </a>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  {/if}
  <span class="visually-hidden" role="status">{count === 0 ? "" : counted("bell.label", count)}</span>
</div>
