<script lang="ts">
  // The sessions of the user (ADR-0020, PR 16): native and portal, with
  // their end and the state of their recording. A sealed RDP or VNC
  // recording is replayed here (ADR-0023, ADR-0029), an SSH transcript
  // replayed in a terminal (ADR-0016), the journal of a web application
  // read (ADR-0030), its screen replayed when an isolated browser showed it
  // (ADR-0013).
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
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatDay, formatDuration, formatTime, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { inTab, nameOf, techOf } from "./targets";

  interface Props {
    /** The list of the audit role: every user, with a reason to replay
     *  the session of another; `me` is the user name of the portal. */
    audit?: boolean;
    /** Whose sessions to list first, for the audit role. */
    about?: string;
    me?: string;
    onFailure: (e: unknown) => string | null;
  }
  let { audit = false, about = "", me = "", onFailure }: Props = $props();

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
  // svelte-ignore state_referenced_locally (where the filter starts)
  let filter = $state(about);
  let reasonDialog = $state<HTMLDialogElement | null>(null);
  let returnTo: string | null = null;

  const draftLength = $derived([...draft.trim()].length);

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
      reasonDialog?.showModal();
      document.getElementById("audit-reason")?.focus();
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

  /** The sessions, one group per day. */
  let days = $derived.by(() => {
    const out: { day: string; sessions: AccessSession[] }[] = [];
    for (const s of sessions ?? []) {
      const day = formatDay(s.opened_at);
      const last = out[out.length - 1];
      if (last !== undefined && last.day === day) {
        last.sessions.push(s);
      } else {
        out.push({ day, sessions: [s] });
      }
    }
    return out;
  });

  /** When, how long, what, and how it ended when that is worth a word. */
  function describe(s: AccessSession): string {
    const kind = t(`kind.${s.protocol}` as Key);
    const channel = s.channel === "web" ? "" : ` ${t(s.channel === "cli" ? "sessions.native" : "sessions.federated")}`;
    if (s.closed_at === null || s.end === null) {
      return `${t("sessions.since", { time: formatTime(s.opened_at) })} ${kind}${channel}.`;
    }
    const passed = t("sessions.lasted", {
      time: formatTime(s.opened_at),
      duration: formatDuration(s.closed_at - s.opened_at),
    });
    const end = s.end === "closed" ? "" : ` ${t(`end.${s.end}` as Key)}`;
    return `${passed} ${kind}${channel}.${end}`;
  }
</script>

{#if replaying !== null && inTab(replaying)}
  <JournalView session={replaying} {reason} onLeave={leaveReplay} {onFailure} />
{:else}
  {#if replaying !== null && replaying.protocol === "ssh"}
    <TranscriptView session={replaying} {reason} onLeave={leaveReplay} {onFailure} />
  {:else if replaying !== null}
    <ReplayView session={replaying} {reason} onLeave={leaveReplay} {onFailure} />
  {/if}
  {#if audit}<a class="back" href="#account"><Icon name="back" />{t("title.account")}</a>{/if}
  <div class="heading">
    <h1 id={audit ? "titre-audit" : "titre-sessions"} tabindex="-1">{t(audit ? "audit.title" : "sessions.title")}</h1>
    <a class="button secondary" href="#search">{t("sessions.searchIn")}</a>
    <button type="button" class="secondary" onclick={load} disabled={loading}>{t("sessions.refresh")}</button>
  </div>
  {#if audit}
    <p class="lead">{t("audit.intro")}</p>
    <form class="search" role="search" onsubmit={search}>
      <label class="visually-hidden" for="audit-filter">{t("audit.filter")}</label>
      <Icon name="search" />
      <input id="audit-filter" type="search" maxlength="64" placeholder={t("audit.filter")} bind:value={filter} />
      <button type="submit" disabled={loading}>{t("audit.search")}</button>
    </form>
  {/if}
  {#if asking !== null}
    <dialog class="confirm" bind:this={reasonDialog} onclose={cancelReason} aria-labelledby="titre-motif">
      <form onsubmit={confirmReason}>
        <h2 id="titre-motif">{t("audit.reasonTitle", { target: nameOf(asking), user: asking.user ?? "" })}</h2>
        <p class="muted">{t("audit.reasonIntro")}</p>
        <div class="field">
          <label for="audit-reason">{t("audit.reason")}</label>
          <textarea
            id="audit-reason"
            bind:value={draft}
            rows="3"
            maxlength={MAX_REASON}
            required
            aria-describedby="audit-reason-help"
          ></textarea>
          <p id="audit-reason-help" class="hint">
            {t("audit.reasonHelp", { count: draftLength, min: MIN_REASON, max: MAX_REASON })}
          </p>
        </div>
        <button type="submit" class="wide" disabled={draftLength < MIN_REASON || draftLength > MAX_REASON}>
          {t("audit.reasonConfirm")}
        </button>
        <button type="button" class="link wide" onclick={() => reasonDialog?.close()}>{t("common.cancel")}</button>
      </form>
    </dialog>
  {/if}
  {#if error}<ErrorNote code={error} />{/if}
  {#if sessions === null}
    <p class="muted">{error === null ? t("sessions.loading") : ""}</p>
  {:else if sessions.length === 0}
    <p class="lead">{t("sessions.empty")}</p>
  {:else}
    {#each days as d (d.day)}
      <section>
        <h2 class="day">{d.day}</h2>
        <ul class="lines">
          {#each d.sessions as s (s.id)}
            <li class="line">
              <div class="line-text">
                <h3 class="line-name">{nameOf(s)}</h3>
                <p class="muted">
                  {#if audit}<strong>{s.user ?? ""}</strong>.{/if}
                  {describe(s)} <span class="mono">{techOf(s)}</span>
                </p>
              </div>
              {#if s.emergency === true}<span class="chip wait">{t("emergency.flag")}</span>{/if}
              <span class="muted">
                {t(s.recording === null ? "recording.none" : (`recording.${s.recording}` as Key))}
              </span>
              {#if replayable(s)}
                <button
                  type="button"
                  class="secondary"
                  id={`rejeu-${s.id}`}
                  onclick={() => void replay(s)}
                  aria-label={t(inTab(s) ? "sessions.journalOf" : "sessions.replayOf", {
                    name: nameOf(s),
                    target: techOf(s),
                  })}
                >
                  {#if !inTab(s)}<Icon name="play" />{/if}{t(
                    inTab(s) ? "sessions.journalAction" : "sessions.replayAction",
                  )}
                </button>
              {/if}
            </li>
          {/each}
        </ul>
      </section>
    {/each}
  {/if}
{/if}
