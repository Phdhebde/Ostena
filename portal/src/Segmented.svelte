<script lang="ts" generics="T extends string">
  // One choice among a few, all shown: radio buttons side by side.
  interface Props {
    legend: string;
    name: string;
    value: T;
    options: readonly { value: T; label: string; lang?: string }[];
    onChange: (value: T) => void;
  }
  let { legend, name, value, options, onChange }: Props = $props();
</script>

<fieldset class="segmented">
  <legend>{legend}</legend>
  <div>
    {#each options as o (o.value)}
      <label lang={o.lang}>
        <input type="radio" {name} value={o.value} checked={o.value === value} onchange={() => onChange(o.value)} />
        <span>{o.label}</span>
      </label>
    {/each}
  </div>
</fieldset>
