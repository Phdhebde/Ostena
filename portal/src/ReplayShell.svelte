<script lang="ts">
  // The frame of a replay (ADR-0016, ADR-0023), over the whole window: the
  // name of the recorded session, its screen, and the controls. The
  // players themselves are in ReplayView (desktops) and TranscriptView
  // (terminals).
  import { onMount } from "svelte";
  import type { Snippet } from "svelte";
  import type { AccessSession } from "./api";
  import Icon from "./Icon.svelte";
  import { formatWhen, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import type { Ending } from "./rdp/replay";
  import { nameOf, techOf } from "./targets";

  interface Props {
    session: AccessSession;
    phase: "loading" | "ready" | "failed";
    failure: string | null;
    playing: boolean;
    /** Milliseconds played, and the length the core recorded. */
    position: number;
    speed: number;
    ending: Ending | null;
    clock: (ms: number) => string;
    onToggle: () => void;
    onRestart: () => void;
    onSpeed: (speed: number) => void;
    onLeave: () => void;
    children: Snippet;
    /** What the recording says besides its screen. */
    notes?: Snippet;
  }
  let {
    session,
    phase,
    failure,
    playing,
    position,
    speed,
    ending,
    clock,
    onToggle,
    onRestart,
    onSpeed,
    onLeave,
    children,
    notes,
  }: Props = $props();

  const SPEEDS = [1, 2, 4, 8] as const;
  let dialog: HTMLDialogElement;
  let duration = $derived(
    session.closed_at === null ? null : Math.max(0, session.closed_at - session.opened_at) * 1000,
  );

  onMount(() => dialog.showModal());

  function failureMessage(code: string): string {
    if (code === "WEB-E005") {
      return t("replay.unavailable");
    }
    return code.startsWith("REC-") ? t("replay.unreadable") : refusalMessage(code);
  }
</script>

<dialog class="replay" bind:this={dialog} onclose={onLeave} aria-labelledby="titre-rejeu">
  <div class="replay-top">
    <div class="pill">
      <button type="button" class="round" aria-label={t("replay.back")} onclick={() => dialog.close()}>
        <Icon name="back" />
      </button>
      <h2 id="titre-rejeu"><span class="visually-hidden">{t("replay.title")} </span>{nameOf(session)}</h2>
      <span class="recorded">
        {session.user === undefined ? "" : `${session.user}, `}{formatWhen(session.opened_at)}.
        {t(session.recording === null ? "recording.none" : (`recording.${session.recording}` as Key))}
      </span>
    </div>
  </div>
  <div class="replay-stage">
    {#if phase === "loading"}
      <p role="status">{t("replay.loading")}</p>
    {:else if phase === "failed" && failure !== null}
      <p class="error" role="alert">{failureMessage(failure)} <span class="code">({failure})</span></p>
    {/if}
    {@render children()}
  </div>
  <div class="replay-notes">
    <p class="mono">{techOf(session)}</p>
    {#if ending !== null}
      <p role="status">
        {ending.complete ? t("replay.ended") : t("replay.cut", { code: ending.error ?? "REC-E005" })}
      </p>
    {/if}
    {@render notes?.()}
  </div>
  <div class="replay-bottom" hidden={phase !== "ready"}>
    <div class="pill">
      <button type="button" class="round big" aria-label={t(playing ? "replay.pause" : "replay.play")} onclick={onToggle}>
        <Icon name={playing ? "pause" : "play"} />
      </button>
      <span class="mono" role="timer" aria-live="off">{clock(position)}</span>
      {#if duration !== null && duration > 0}
        <progress max={duration} value={Math.min(position, duration)} aria-label={t("replay.progress")}></progress>
        <span class="mono">{clock(duration)}</span>
      {/if}
      <label>
        <span class="visually-hidden">{t("replay.speed")}</span>
        <select value={speed} onchange={(e) => onSpeed(Number(e.currentTarget.value))}>
          {#each SPEEDS as s (s)}
            <option value={s}>{s}×</option>
          {/each}
        </select>
      </label>
      <button type="button" class="restart" onclick={onRestart}>{t("replay.restart")}</button>
    </div>
  </div>
</dialog>
