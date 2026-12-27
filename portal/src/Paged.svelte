<script lang="ts" generics="T">
  // A list that is all here, shown by pages.
  import type { Snippet } from "svelte";
  import Pages from "./Pages.svelte";
  import { SIZES, pageOf, pagesIn } from "./pages";

  interface Props {
    items: readonly T[];
    /** What is listed: the name of the navigation. */
    label: string;
    children: Snippet<[T[]]>;
  }
  let { items, label, children }: Props = $props();

  let wanted = $state(1);
  let size = $state(SIZES[0] ?? 25);
  /** The list may have become shorter. */
  const page = $derived(Math.min(wanted, pagesIn(items.length, size)));
</script>

{@render children(pageOf(items, page, size))}
<Pages
  {page}
  {size}
  total={items.length}
  {label}
  onPage={(n) => (wanted = n)}
  onSize={(n) => {
    size = n;
    wanted = 1;
  }}
/>
