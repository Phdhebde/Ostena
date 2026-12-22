<script lang="ts">
  // The information notice of the persons whose sessions are recorded
  // (`[core.notice]`), in the language of the portal: plain text.
  import type { Notice } from "./api";
  import { lang } from "./i18n.svelte";
  let { notice }: { notice: Notice } = $props();
</script>

<p class="notice-text">{lang() === "fr" ? notice.fr : notice.en}</p>
