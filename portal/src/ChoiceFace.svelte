<script lang="ts">
  // One thing to choose, as every list of choices shows it.
  import type { Choice } from "./choices";
  import Icon from "./Icon.svelte";
  import { initialsOf } from "./people";

  let { choice }: { choice: Choice } = $props();
</script>

{#if choice.icon === null}
  <span class="face small" aria-hidden="true">{initialsOf(choice.name)}</span>
{:else}
  <span class="face small thing"><Icon name={choice.icon} /></span>
{/if}
<span class="pick-text"><strong>{choice.name}</strong><span class="muted">{choice.hint}</span></span>
