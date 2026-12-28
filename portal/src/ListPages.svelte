<script lang="ts" generics="T">
  // The foot of a list that the core holds.
  import type { Listing } from "./listing.svelte";
  import Pages from "./Pages.svelte";

  interface Props {
    list: Listing<T>;
    /** What is listed: the name of the navigation. */
    label: string;
  }
  let { list, label }: Props = $props();
</script>

<Pages page={list.page} size={list.size} total={list.total} {label} onPage={(n) => list.turn(n)} onSize={(n) => list.resize(n)} />
