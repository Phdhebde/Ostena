<script lang="ts">
  // The documentation of this version, without any network (M5, line 19).
  import { onMount, tick } from "svelte";
  import { guidePage, guides } from "./api";
  import { asked, matching } from "./help";
  import type { Block, Entry, Inline } from "./help";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  const PARTS = ["use", "run", "privacy"] as const;
  let entries = $state.raw<Entry[]>([]);
  let shown = $state.raw<{ name: string; blocks: Block[] } | null>(null);
  let words = $state("");
  let error = $state<string | null>(null);
  let found = $derived(matching(entries, words));

  /** Follows the address: the summary, a page, or a heading of it. */
  async function follow() {
    const wanted = asked(window.location.hash);
    if (wanted.page === null) {
      shown = null;
      return;
    }
    error = null;
    if (shown?.name !== wanted.page) {
      try {
        const blocks = await guidePage(wanted.page);
        if (asked(window.location.hash).page !== wanted.page) {
          return;
        }
        shown = { name: wanted.page, blocks };
      } catch (e) {
        shown = null;
        error = onFailure(e);
        return;
      }
    }
    await tick();
    const target = document.getElementById(wanted.heading === null ? "titre-help" : `aide-${wanted.heading}`);
    if (wanted.heading === null) {
      window.scrollTo(0, 0);
    } else {
      target?.scrollIntoView();
    }
    target?.focus({ preventScroll: true });
  }

  onMount(() => {
    const changed = () => void follow();
    window.addEventListener("hashchange", changed);
    guides()
      .then((s) => {
        entries = s;
      })
      .catch((e) => {
        error = onFailure(e);
      });
    void follow();
    return () => window.removeEventListener("hashchange", changed);
  });
</script>

{#snippet line(parts: Inline[])}{#each parts as part}{#if typeof part === "string"}{part}{:else if "code" in part}<code>{part.code}</code>{:else if "strong" in part}<strong>{@render line(part.strong)}</strong>{:else if "em" in part}<em>{@render line(part.em)}</em>{:else if part.to !== undefined}<a href={part.to}>{@render line(part.link)}</a>{:else}{@render line(part.link)}{/if}{/each}{/snippet}

{#snippet body(blocks: Block[])}
  {#each blocks as block}
    {#if "heading" in block}
      {#if block.level === 1}
        <h1 id="titre-help" tabindex="-1">{@render line(block.heading)}</h1>
      {:else}
        <svelte:element this={`h${block.level}`} id={`aide-${block.id}`} tabindex="-1">{@render line(block.heading)}</svelte:element>
      {/if}
    {:else if "text" in block}
      <p>{@render line(block.text)}</p>
    {:else if "pre" in block}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex (scrolled by the keyboard) -->
      <pre tabindex="0"><code>{block.pre}</code></pre>
    {:else if "quote" in block}
      <blockquote>{@render body(block.quote)}</blockquote>
    {:else if "items" in block}
      <svelte:element this={block.start === null ? "ul" : "ol"} start={block.start ?? undefined}>
        {#each block.items as item}
          <li>
            {#if item[0] !== undefined && "text" in item[0]}{@render line(item[0].text)}{@render body(item.slice(1))}{:else}{@render body(item)}{/if}
          </li>
        {/each}
      </svelte:element>
    {:else if "head" in block}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex (scrolled by the keyboard) -->
      <div class="table-wrap" tabindex="0" role="group" aria-label={t("title.help")}>
        <table>
          <thead><tr>{#each block.head as cell}<th scope="col">{@render line(cell)}</th>{/each}</tr></thead>
          <tbody>
            {#each block.rows as row}<tr>{#each row as cell}<td>{@render line(cell)}</td>{/each}</tr>{/each}
          </tbody>
        </table>
      </div>
    {:else}
      <hr />
    {/if}
  {/each}
{/snippet}

{#if shown !== null}
  <a class="help-back" href="#help"><Icon name="back" />{t("help.back")}</a>
  <article class="help-page" lang="fr">{@render body(shown.blocks)}</article>
{:else}
  <h1 id="titre-help" tabindex="-1">{t("title.help")}</h1>
  <p>{t("help.intro")}</p>
  {#if error !== null}<ErrorNote code={error} />{/if}
  <label class="help-search">
    <span>{t("help.search")}</span>
    <input type="search" bind:value={words} autocomplete="off" />
  </label>
  <nav aria-label={t("help.summary")}>
    {#each PARTS as part}
      {@const own = found.filter((e) => e.part === part)}
      {#if own.length > 0}
        <h2>{t(`help.${part}` as Key)}</h2>
        <ul class="help-list" lang="fr">
          {#each own as entry (entry.name)}<li><a href={`#help/${entry.name}`}>{entry.title}</a></li>{/each}
        </ul>
      {/if}
    {/each}
  </nav>
  {#if entries.length > 0 && found.length === 0}<p role="status">{t("help.none")}</p>{/if}
{/if}
