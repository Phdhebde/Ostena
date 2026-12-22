<script lang="ts">
  // A refusal: its message and its stable code, announced.
  import { refusalMessage } from "./i18n.svelte";
  let { code, id }: { code: string; id?: string } = $props();
</script>

<p {id} class="error" role="alert">{refusalMessage(code)} <span class="code">({code})</span></p>
