<script lang="ts">
  // The symbol of Ostena: the ring, and the bar that goes through it.
  // `waves` draws the same ring again around it, wider and fainter.
  let { kind = "", waves = false }: { kind?: string; waves?: boolean } = $props();
  const WAVES = [1.42, 1.9, 2.45];
</script>

<svg class={`ring ${kind}`} viewBox="18 18 92 92" aria-hidden="true" focusable="false">
  {#if waves}
    {#each WAVES as k (k)}
      <path
        class="wave"
        d="M83.08 90.53 A36 36 0 1 0 44.92 90.53"
        transform={`translate(64 64) scale(${k}) translate(-64 -64)`}
      />
    {/each}
  {/if}
  <path class="arc" d="M83.08 90.53 A36 36 0 1 0 44.92 90.53" />
  <rect class="bar" x="59" y="70" width="10" height="38" rx="5" />
</svg>
