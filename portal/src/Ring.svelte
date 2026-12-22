<script lang="ts">
  // The symbol of Ostena: the ring, and the bar that goes through it.
  let { kind = "" }: { kind?: string } = $props();
</script>

<svg class={`ring ${kind}`} viewBox="18 18 92 92" aria-hidden="true" focusable="false">
  <path class="arc" d="M83.08 90.53 A36 36 0 1 0 44.92 90.53" />
  <rect class="bar" x="59" y="70" width="10" height="38" rx="5" />
</svg>
