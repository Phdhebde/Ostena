<script lang="ts">
  // The sessions of the user (ADR-0020, PR 16): native and portal, with
  // their end and the state of their recording. A sealed RDP or VNC
  // recording is replayed here (ADR-0023, ADR-0029), an SSH transcript
  // replayed in a terminal (ADR-0016), the journal of a web application
  // read (ADR-0030).
  import { onMount, tick } from "svelte";
  import { accessSessions } from "./api";
  import JournalView from "./JournalView.svelte";
  import ReplayView from "./ReplayView.svelte";
  import TranscriptView from "./TranscriptView.svelte";
  import type { AccessSession } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    screenReader?: boolean;
    onFailure: (e: unknown) => string | null;
  }
  let { screenReader = false, onFailure }: Props = $props();

  let sessions = $state<AccessSession[] | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let replaying = $state<AccessSession | null>(null);
  let returnTo: string | null = null;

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

  /** Whether the portal replays the recording of `s`: sealed, complete or
   *  not (every protocol has its player). */
  function replayable(s: AccessSession): boolean {
    return s.recording === "sealed" || s.recording === "incomplete";
  }

  function replay(s: AccessSession) {
    returnTo = s.id;
    replaying = s;
  }

  async function leaveReplay() {
    replaying = null;
    await tick();
    if (returnTo !== null) {
      document.getElementById(`rejeu-${returnTo}`)?.focus();
    }
  }

  function stateOf(s: AccessSession): string {
    if (s.closed_at === null || s.end === null) {
      return t("sessions.open");
    }
    return t("sessions.closedAt", { date: formatDate(s.closed_at), reason: t(`end.${s.end}` as Key) });
  }
</script>

{#if replaying !== null && replaying.protocol === "web"}
  <JournalView session={replaying} onLeave={leaveReplay} {onFailure} />
{:else if replaying !== null && replaying.protocol === "ssh"}
  <TranscriptView session={replaying} {screenReader} onLeave={leaveReplay} {onFailure} />
{:else if replaying !== null}
  <ReplayView session={replaying} onLeave={leaveReplay} {onFailure} />
{:else}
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
                <td>
                  {#if replayable(s)}
                    <button
                      type="button"
                      class="secondary inline"
                      id={`rejeu-${s.id}`}
                      onclick={() => replay(s)}
                      aria-label={t(s.protocol === "web" ? "sessions.journalOf" : "sessions.replayOf", {
                        target: `${s.account}@${s.resource}`,
                      })}
                    >
                      {t(s.protocol === "web" ? "sessions.journalAction" : "sessions.replayAction")}
                    </button>
                  {:else}
                    <span class="muted">{t("sessions.replayNone")}</span>
                  {/if}
                </td>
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
{/if}
