<script lang="ts">
  // The sessions of the user (ADR-0020, PR 16): native and portal, with
  // their end and the state of their recording. A sealed RDP or VNC
  // recording is replayed here (ADR-0023, ADR-0029), an SSH transcript
  // replayed in a terminal (ADR-0016), the journal of a web application
  // read (ADR-0030).
  //
  // For the audit role (`audit`), the same page lists the sessions of every
  // user; replaying the session of another user asks for a reason first,
  // written by the core in `recording.viewed` (plan M3, R8).
  import { onMount, tick } from "svelte";
  import { accessSessions, auditSessions } from "./api";
  import JournalView from "./JournalView.svelte";
  import ReplayView from "./ReplayView.svelte";
  import TranscriptView from "./TranscriptView.svelte";
  import type { AccessSession } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    screenReader?: boolean;
    /** The list of the audit role: every user, with a reason to replay
     *  the session of another; `me` is the user name of the portal. */
    audit?: boolean;
    me?: string;
    onFailure: (e: unknown) => string | null;
  }
  let { screenReader = false, audit = false, me = "", onFailure }: Props = $props();

  /** Bounds of a reason, as the core checks them (WEB-E006 otherwise). */
  const MIN_REASON = 10;
  const MAX_REASON = 256;

  let sessions = $state<AccessSession[] | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let replaying = $state<AccessSession | null>(null);
  let reason = $state<string | undefined>(undefined);
  /** The session of another user whose reason is being asked. */
  let asking = $state<AccessSession | null>(null);
  let draft = $state("");
  let filter = $state("");
  let reasonField = $state<HTMLTextAreaElement | null>(null);
  let returnTo: string | null = null;

  const draftLength = $derived([...draft.trim()].length);
  /** The heading the portal focuses on arrival (`titre-<view>`). */
  const titleId = $derived(audit ? "titre-audit" : "titre-sessions");

  async function load() {
    loading = true;
    error = null;
    try {
      sessions = audit ? await auditSessions(filter.trim()) : await accessSessions();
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

  async function replay(s: AccessSession) {
    returnTo = s.id;
    if (audit && s.user !== undefined && s.user !== me) {
      asking = s;
      draft = "";
      await tick();
      reasonField?.focus();
      return;
    }
    reason = undefined;
    replaying = s;
  }

  function confirmReason(e: SubmitEvent) {
    e.preventDefault();
    if (asking === null || draftLength < MIN_REASON || draftLength > MAX_REASON) {
      return;
    }
    reason = draft.trim();
    replaying = asking;
    asking = null;
  }

  async function cancelReason() {
    asking = null;
    await tick();
    if (returnTo !== null) {
      document.getElementById(`rejeu-${returnTo}`)?.focus();
    }
  }

  function search(e: SubmitEvent) {
    e.preventDefault();
    void load();
  }

  async function leaveReplay() {
    replaying = null;
    reason = undefined;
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
  <JournalView session={replaying} {reason} onLeave={leaveReplay} {onFailure} />
{:else if replaying !== null && replaying.protocol === "ssh"}
  <TranscriptView session={replaying} {reason} {screenReader} onLeave={leaveReplay} {onFailure} />
{:else if replaying !== null}
  <ReplayView session={replaying} {reason} onLeave={leaveReplay} {onFailure} />
{:else}
  <section class="page" aria-labelledby={titleId}>
    <h1 id={titleId} tabindex="-1">{t(audit ? "audit.title" : "sessions.title")}</h1>
    <p>{t(audit ? "audit.intro" : "sessions.intro")}</p>
    {#if audit}
      <form class="filter" role="search" onsubmit={search}>
        <label for="audit-filter">{t("audit.filter")}</label>
        <input id="audit-filter" type="search" maxlength="64" bind:value={filter} />
        <button type="submit" class="secondary inline" disabled={loading}>{t("audit.search")}</button>
      </form>
    {/if}
    {#if asking !== null}
      <form class="card reason" aria-labelledby="titre-motif" onsubmit={confirmReason}>
        <h2 id="titre-motif">{t("audit.reasonTitle", { target: `${asking.account}@${asking.resource}`, user: asking.user ?? "" })}</h2>
        <p>{t("audit.reasonIntro")}</p>
        <div class="field">
          <label for="audit-reason">{t("audit.reason")}</label>
          <textarea
            id="audit-reason"
            bind:this={reasonField}
            bind:value={draft}
            rows="3"
            maxlength={MAX_REASON}
            required
            aria-describedby="audit-reason-help"
          ></textarea>
          <p id="audit-reason-help" class="muted">
            {t("audit.reasonHelp", { count: draftLength, min: MIN_REASON, max: MAX_REASON })}
          </p>
        </div>
        <button type="submit" disabled={draftLength < MIN_REASON || draftLength > MAX_REASON}>
          {t("audit.reasonConfirm")}
        </button>
        <button type="button" class="secondary" onclick={cancelReason}>{t("audit.reasonCancel")}</button>
      </form>
    {/if}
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
              {#if audit}
                <th scope="col">{t("audit.user")}</th>
              {/if}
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
                {#if audit}
                  <td class="mono">{s.user ?? ""}</td>
                {/if}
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
                      onclick={() => void replay(s)}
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
