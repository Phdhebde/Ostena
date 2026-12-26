<script lang="ts">
  // A refusal: its message (of the field at fault, when the core names it)
  // and its stable code, announced.
  import { refusalMessage } from "./i18n.svelte";
  let { code, field = null, id }: { code: string; field?: string | null; id?: string } = $props();
</script>

<p {id} class="error" role="alert">{refusalMessage(code, field)} <span class="code">({code})</span></p>
