<script lang="ts">
  // The sessions of the user (ADR-0020, PR 16): native and portal, with
  // their end and the state of their recording. The replay of a recording
  // comes with PR 14: its column is already here.
  import { onMount } from "svelte";
  import { accessSessions } from "./api";
  import type { AccessSession } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  let sessions = $state<AccessSession[] | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);

  async function load() {
    loading = true;
    error = null;
    try {
      sessions = await accessSessions();
    } catch (e) {
      error = onFailure(e);
    } finally {
      loading = false;
    }
  }

  onMount(load);

  function stateOf(s: AccessSession): string {
    if (s.closed_at === null || s.end === null) {
      return t("sessions.open");
    }
    return t("sessions.closedAt", { date: formatDate(s.closed_at), reason: t(`end.${s.end}` as Key) });
  }
</script>

<section class="page" aria-labelledby="titre-sessions">
  <h1 id="titre-sessions" tabindex="-1">{t("sessions.title")}</h1>
  <p>{t("sessions.intro")}</p>
  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}
  {#if sessions === null}
    <p class="status">{loading ? t("sessions.loading") : ""}</p>
  {:else if sessions.length === 0}
    <p class="empty">{t("sessions.empty")}</p>
  {:else}
    <div class="table-wrap">
      <table>
        <caption>{t("sessions.caption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("sessions.opened")}</th>
            <th scope="col">{t("sessions.target")}</th>
            <th scope="col">{t("sessions.protocol")}</th>
            <th scope="col">{t("sessions.channel")}</th>
            <th scope="col">{t("sessions.state")}</th>
            <th scope="col">{t("sessions.recording")}</th>
            <th scope="col">{t("sessions.replay")}</th>
          </tr>
        </thead>
        <tbody>
          {#each sessions as s (s.id)}
            <tr>
              <td>{formatDate(s.opened_at)}</td>
              <th scope="row" class="mono">{s.account}@{s.resource}</th>
              <td>{t(`protocol.${s.protocol}` as Key)}</td>
              <td>{t(`channel.${s.channel}` as Key)}</td>
              <td>{stateOf(s)}</td>
              <td>{t(s.recording === null ? "recording.none" : (`recording.${s.recording}` as Key))}</td>
              <!-- The replay of PR 14 takes this cell. -->
              <td class="muted">{t("sessions.replaySoon")}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <button type="button" class="secondary inline" onclick={load} disabled={loading}>
    {t("sessions.refresh")}
  </button>
</section>
