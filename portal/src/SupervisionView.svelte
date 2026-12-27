<script lang="ts">
  // The sessions in progress of every user, for the role supervisor
  // (ADR-0045): who is where, a message to the user, an observation, a cut. The core
  // decides, records and sends; the list is read again every few seconds,
  // without counting as an activity of the supervisor.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { ApiError, SUPERVISION_TEXT_BYTES, SUPERVISION_TEXT_MAX, supervision } from "./api";
  import type { LiveSession, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatTime, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { nameOf, techOf } from "./targets";
  import WatchView from "./WatchView.svelte";

  interface Props {
    /** Who looks: what they may do with a session. */
    me: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { me, onFailure }: Props = $props();

  const REFRESH_MS = 5000;

  let sessions = $state<LiveSession[] | null>(null);
  let truncated = $state(false);
  let error = $state<string | null>(null);
  let done = $state("");
  let filter = $state("");
  let busy = $state(false);
  /** The session a dialog is open for, and what it asks. */
  type Act = "cut" | "message" | "watch";
  let asking = $state<{ session: LiveSession; act: Act } | null>(null);
  let watched = $state<LiveSession | null>(null);
  let draft = $state("");
  let refused = $state<string | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);
  let returnTo: string | null = null;

  const length = $derived([...draft.trim()].length);
  const fits = $derived(
    length > 0 &&
      length <= SUPERVISION_TEXT_MAX &&
      new TextEncoder().encode(draft.trim()).length <= SUPERVISION_TEXT_BYTES,
  );

  async function load(background = false) {
    try {
      const list = await supervision.live(filter.trim(), background);
      sessions = list.sessions;
      truncated = list.truncated;
      error = null;
    } catch (e) {
      error = onFailure(e);
    }
  }

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible" && !busy) {
        void load(true);
      }
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  });

  function search(e: SubmitEvent) {
    e.preventDefault();
    void load();
  }

  async function ask(session: LiveSession, act: Act, from: string) {
    returnTo = from;
    draft = "";
    refused = null;
    done = "";
    asking = { session, act };
    await tick();
    dialog?.showModal();
    document.getElementById("supervision-text")?.focus();
  }

  async function closed() {
    asking = null;
    if (watched !== null) {
      return;
    }
    await back();
  }

  async function stopped() {
    watched = null;
    await back();
    void load(true);
  }

  async function back() {
    await tick();
    // The button goes with a session that ended.
    const button = returnTo === null ? null : document.getElementById(returnTo);
    (button ?? document.getElementById("titre-live"))?.focus();
  }

  async function confirm(e: SubmitEvent) {
    e.preventDefault();
    if (asking === null || !fits || busy) {
      return;
    }
    const { session, act } = asking;
    const names = { user: session.user, target: nameOf(session) };
    busy = true;
    refused = null;
    try {
      if (act === "cut") {
        const { delivered } = await supervision.cut(session.id, draft.trim());
        done = t(delivered ? "live.cutDone" : "live.cutWaiting", names);
      } else if (act === "watch") {
        await supervision.watch(session.id, draft.trim());
        watched = session;
      } else {
        await supervision.tell(session.id, draft.trim());
        done = t("live.told", names);
      }
      dialog?.close();
    } catch (failure) {
      if (failure instanceof ApiError && failure.code === "WEB-E005") {
        done = t("live.over", names);
        dialog?.close();
      } else {
        refused = onFailure(failure);
      }
    } finally {
      busy = false;
    }
    await load(true);
  }

  function describe(s: LiveSession): string {
    const channel = s.channel === "web" ? "" : ` ${t(s.channel === "cli" ? "sessions.native" : "sessions.federated")}`;
    const end = s.ends_at === null ? "" : ` ${t("live.until", { time: formatTime(s.ends_at) })}`;
    return `${t("sessions.since", { time: formatTime(s.opened_at) })}${end} ${t(`kind.${s.protocol}` as Key)}${channel}.`;
  }
</script>

<div class="heading">
  <h1 id="titre-live" tabindex="-1">{t("title.live")}</h1>
  <button type="button" class="secondary" onclick={() => void load()}>{t("sessions.refresh")}</button>
</div>
<p class="lead">{t("live.intro")}</p>
<form class="search" role="search" onsubmit={search}>
  <label class="visually-hidden" for="live-filter">{t("audit.filter")}</label>
  <Icon name="search" />
  <input id="live-filter" type="search" maxlength="64" placeholder={t("audit.filter")} bind:value={filter} />
  <button type="submit">{t("audit.search")}</button>
</form>
<p id="live-result" class={done === "" ? "visually-hidden" : "muted"} role="status">{done}</p>
{#if error}<ErrorNote code={error} />{/if}
{#if asking !== null}
  <dialog class="confirm" bind:this={dialog} onclose={closed} aria-labelledby="titre-supervision">
    <form onsubmit={confirm}>
      <h2 id="titre-supervision">
        {t(`live.${asking.act}Title`, {
          target: nameOf(asking.session),
          user: asking.session.user,
        })}
      </h2>
      <p class="muted">{t(`live.${asking.act}Intro`)}</p>
      <div class="field">
        <label for="supervision-text">{t(asking.act === "message" ? "live.message" : "live.reason")}</label>
        <!-- One line: a terminal shows it. -->
        <input
          id="supervision-text"
          type="text"
          autocomplete="off"
          maxlength={SUPERVISION_TEXT_MAX}
          required
          bind:value={draft}
          aria-describedby="supervision-help"
        />
        <p id="supervision-help" class="hint">
          {t("live.textHelp", { count: length, max: SUPERVISION_TEXT_MAX })}
        </p>
      </div>
      {#if refused}<ErrorNote code={refused} />{/if}
      <button type="submit" class="wide" disabled={!fits || busy}>
        {t(`live.${asking.act}Confirm`)}
      </button>
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}
{#if watched !== null}<WatchView session={watched} onLeave={() => void stopped()} {onFailure} />{/if}
{#if sessions === null}
  <p class="muted">{error === null ? t("sessions.loading") : ""}</p>
{:else if sessions.length === 0}
  <p class="lead">{t("live.empty")}</p>
{:else}
  <ul class="lines">
    {#each sessions as s (s.id)}
      <li class="line">
        <div class="line-text">
          <h2 class="line-name">{nameOf(s)}</h2>
          <p class="muted"><strong>{s.user}</strong>. {describe(s)} <span class="mono">{techOf(s)}</span></p>
        </div>
        {#if s.waiting === true && !s.cut}<span class="chip wait">{t("live.waiting")}</span>{/if}
        {#if s.emergency === true}<span class="chip wait">{t("emergency.flag")}</span>{/if}
        {#if s.cut}
          <span class="chip bad">{t("live.cutSent")}</span>
        {:else}
          {#if s.messages && may(me, "sessions.observe")}
            <button
              type="button"
              class={s.waiting === true ? undefined : "secondary"}
              id={`watch-${s.id}`}
              aria-label={t("live.watchLabel", { user: s.user, target: nameOf(s) })}
              onclick={() => void ask(s, "watch", `watch-${s.id}`)}>{t("live.watchAction")}</button
            >
          {/if}
          {#if s.messages && may(me, "sessions.message")}
            <button
              type="button"
              class="secondary"
              id={`message-${s.id}`}
              aria-label={t("live.messageLabel", { user: s.user, target: nameOf(s) })}
              onclick={() => void ask(s, "message", `message-${s.id}`)}>{t("live.messageAction")}</button
            >
          {/if}
          {#if may(me, "sessions.cut")}<button
            type="button"
            class="secondary"
            id={`cut-${s.id}`}
            aria-label={t("live.cutLabel", { user: s.user, target: nameOf(s) })}
            onclick={() => void ask(s, "cut", `cut-${s.id}`)}>{t("live.cutAction")}</button
          >{/if}
        {/if}
      </li>
    {/each}
  </ul>
  {#if truncated}<p class="hint">{t("live.truncated")}</p>{/if}
{/if}
