<script lang="ts">
  // What is known of an emergency access, the same for whoever opened it
  // and for whoever reviews it.
  import type { EmergencyItem } from "./api";
  import { formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { techOf } from "./targets";

  let { item }: { item: EmergencyItem } = $props();
</script>

<p class="reason">« {item.reason} »</p>
<p class="muted">
  {t("emergency.period", { from: formatWhen(item.opened_at), until: formatWhen(item.until) })}
  {#if item.ended_by !== undefined}{t("emergency.endedBy", { name: item.ended_by })}{/if}
  {t("emergency.sessions", { count: item.sessions })}
  {t(`protocol.${item.protocol}` as Key)}, <span class="mono">{techOf(item)}</span>
</p>
{#if item.ticket !== undefined}
  <p class="muted">
    {t("requests.ticketOf")} <span class="mono">{item.ticket}</span>. {t(`ticketCheck.${item.ticket_check}` as Key)}
  </p>
{/if}
{#if item.review !== undefined}
  <p>
    {t(`verdict.${item.review.verdict}` as Key)}, {t("emergency.reviewedBy", {
      name: item.review.by,
      when: formatWhen(item.review.at),
    })} <span class="reason">« {item.review.note} »</span>
  </p>
{/if}
