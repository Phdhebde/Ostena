<script lang="ts">
  // Why a message did not reach its destination, and what to do about it.
  import { reasonOf } from "./alerts";
  import { t } from "./i18n.svelte";

  let { error }: { error: string } = $props();
  const reason = $derived(reasonOf(error));
</script>

<p class="error" role="alert">
  {t(`alerts.reason.${reason.code}`)} <span class="code">({reason.answer === "" ? "" : `${reason.answer}, `}{reason.code})</span>
</p>
