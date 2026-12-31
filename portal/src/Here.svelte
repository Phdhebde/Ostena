<script lang="ts">
  // Names the page for the breadcrumb, as long as it is shown. Draws nothing.
  import { trail } from "./trail.svelte";
  import type { Place } from "./trail.svelte";

  let { name, under }: Place = $props();
  $effect.pre(() => {
    const mine: Place = { name, under };
    trail.here = mine;
    return () => {
      // The next page may have said its name already.
      if (trail.here === mine) {
        trail.here = null;
      }
    };
  });
</script>
