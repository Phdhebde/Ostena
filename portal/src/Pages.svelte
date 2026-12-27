<script lang="ts">
  // The foot of a long list: what is shown of how many, the pages, and how
  // long they are. Nothing when all of it is on one short page.
  import Icon from "./Icon.svelte";
  import { formatCount, t } from "./i18n.svelte";
  import { SIZES, numbersAround, pagesIn } from "./pages";

  interface Props {
    /** From 1. */
    page: number;
    size: number;
    total: number;
    /** What is listed: the name of the navigation. */
    label: string;
    onPage: (page: number) => void;
    onSize: (size: number) => void;
  }
  let { page, size, total, label, onPage, onSize }: Props = $props();
  const uid = $props.id();

  const pages = $derived(pagesIn(total, size));
</script>

{#if total > (SIZES[0] ?? 0)}
  <nav class="pages" aria-label={label}>
    <p class="muted">
      {t("pages.shown", {
        first: formatCount((page - 1) * size + 1),
        last: formatCount(Math.min(page * size, total)),
        total: formatCount(total),
      })}
    </p>
    {#if pages > 1}
      <ol>
        <li>
          <button type="button" class="secondary" aria-label={t("pages.before")} disabled={page === 1} onclick={() => onPage(page - 1)}
            ><Icon name="back" /></button
          >
        </li>
        {#each numbersAround(page, pages) as n, i (n ?? -i)}
          <li>
            {#if n === null}
              <span class="muted" aria-hidden="true">…</span>
            {:else}
              <button
                type="button"
                class="page-number"
                aria-label={t("pages.number", { page: n })}
                aria-current={n === page ? "page" : undefined}
                onclick={() => onPage(n)}>{n}</button
              >
            {/if}
          </li>
        {/each}
        <li>
          <button type="button" class="secondary" aria-label={t("pages.after")} disabled={page === pages} onclick={() => onPage(page + 1)}
            ><Icon name="path" /></button
          >
        </li>
      </ol>
    {/if}
    <div class="pages-size">
      <label for={`${uid}-size`}>{t("pages.size")}</label>
      <select id={`${uid}-size`} value={size} onchange={(e) => onSize(Number(e.currentTarget.value))}>
        {#each SIZES as s (s)}<option value={s}>{s}</option>{/each}
      </select>
    </div>
  </nav>
{/if}
