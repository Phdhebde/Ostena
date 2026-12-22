<script lang="ts">
  // The replay of a sealed RDP or VNC recording (ADR-0023, § 7; ADR-0029,
  // section 10). The file is fetched window after window (plan M3, PR 14b;
  // each opening is recorded in the audit chain by the core), read and
  // drawn in the browser: the page holds one window at a time, whatever
  // the size of the recording.
  import { onDestroy, onMount } from "svelte";
  import { ApiError, FIRST_WINDOW, UNREACHABLE, recordingWindow } from "./api";
  import type { AccessSession } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import type { Ending, Player } from "./rdp/replay";

  interface Props {
    session: AccessSession;
    /** The reason given by the audit role for the session of another
     *  user (plan M3, R8); `undefined` for the user's own. */
    reason?: string | undefined;
    onLeave: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, reason, onLeave, onFailure }: Props = $props();

  const SPEEDS = [1, 2, 4, 8] as const;

  let canvas: HTMLCanvasElement;
  let backButton: HTMLButtonElement;
  let player: Player | null = null;
  let phase = $state<"loading" | "ready" | "failed">("loading");
  let failure = $state<string | null>(null);
  let playing = $state(false);
  let position = $state(0);
  let speed = $state(1);
  let ending = $state<Ending | null>(null);
  let clock = $state<(ms: number) => string>(() => "");
  let destroyed = false;

  const label = $derived(`${session.account}@${session.resource}`);
  // The length of the session, as the core recorded it: the progress bar.
  const duration = $derived(
    session.closed_at === null ? null : Math.max(0, session.closed_at - session.opened_at) * 1000,
  );

  onMount(async () => {
    try {
      const [module, feeds, wasm] = await Promise.all([
        import("./rdp/replay"),
        import("./cast-player.ts"),
        import("./client").then((m) => m.loadPlayer()),
      ]);
      if (destroyed) {
        return;
      }
      clock = module.clock;
      const opened = await module.Player.create(
        canvas,
        () => feeds.windowFeed((from) => recordingWindow(session.id, from, reason), FIRST_WINDOW),
        (first) => wasm.Replay.firstWindow(first),
        (width, height) => new wasm.RdpScreen(width, height),
        () => new wasm.EgfxScreen(),
      );
      if (destroyed) {
        opened.close();
        return;
      }
      player = opened;
      player.onProgress = (p) => {
        position = p;
        playing = player?.playing ?? false;
      };
      player.onEnd = (end) => {
        ending = end;
        playing = false;
      };
      phase = "ready";
      toggle();
    } catch (e) {
      if (e instanceof ApiError) {
        failure = onFailure(e) ?? e.code;
      } else if (typeof e === "string") {
        // A recording the reader refuses from its header (REC-E…).
        failure = e;
      } else {
        failure = UNREACHABLE;
      }
      phase = "failed";
      backButton?.focus();
    }
  });

  onDestroy(() => {
    destroyed = true;
    player?.close();
  });

  function toggle() {
    if (player === null) {
      return;
    }
    if (player.playing) {
      player.pause();
    } else {
      if (ending !== null) {
        void restart(true);
        return;
      }
      player.play();
    }
    playing = player.playing;
  }

  /** Back to the beginning (the recording is opened again), then plays if
   *  `play`. */
  async function restart(play = false) {
    ending = null;
    playing = false;
    try {
      await player?.restart();
      if (play) {
        player?.play();
        playing = player?.playing ?? false;
      }
    } catch (e) {
      failure = e instanceof ApiError ? (onFailure(e) ?? e.code) : typeof e === "string" ? e : UNREACHABLE;
      phase = "failed";
    }
  }

  function changeSpeed(e: Event) {
    speed = Number((e.currentTarget as HTMLSelectElement).value);
    player?.setSpeed(speed);
  }

  function failureMessage(code: string): string {
    if (code === "WEB-E005") {
      return t("replay.unavailable");
    }
    if (code.startsWith("REC-")) {
      return t("replay.unreadable");
    }
    return refusalMessage(code);
  }

  function endMessage(end: Ending): string {
    return end.complete ? t("replay.ended") : t("replay.cut", { code: end.error ?? "REC-E005" });
  }
</script>

<section class="replay-view" aria-labelledby="titre-rejeu">
  <div class="replay-bar">
    <h1 id="titre-rejeu">
      {t("replay.title")} <span class="mono">{label}</span>
    </h1>
    <button type="button" class="secondary" bind:this={backButton} onclick={onLeave}>
      {t("replay.back")}
    </button>
  </div>
  <p class="muted">
    {t("replay.opened", { date: formatDate(session.opened_at) })}
    · {t(`protocol.${session.protocol}` as Key)}
    · {t(session.recording === null ? "recording.none" : (`recording.${session.recording}` as Key))}
  </p>
  {#if phase === "loading"}
    <p class="status" role="status">{t("replay.loading")}</p>
  {:else if phase === "failed" && failure !== null}
    <p class="error" role="alert">{failureMessage(failure)} <span class="code">({failure})</span></p>
  {/if}
  <div class="replay-controls" hidden={phase !== "ready"}>
    <button type="button" onclick={toggle}>
      {playing ? t("replay.pause") : t("replay.play")}
    </button>
    <button type="button" class="secondary" onclick={() => void restart()}>{t("replay.restart")}</button>
    <label>
      {t("replay.speed")}
      <select value={speed} onchange={changeSpeed}>
        {#each SPEEDS as s (s)}
          <option value={s}>{s}×</option>
        {/each}
      </select>
    </label>
    <span class="mono" role="timer" aria-live="off">
      {clock(position)}{duration === null ? "" : ` / ${clock(duration)}`}
    </span>
    {#if duration !== null && duration > 0}
      <progress max={duration} value={Math.min(position, duration)} aria-label={t("replay.progress")}></progress>
    {/if}
  </div>
  {#if ending !== null}
    <p class="status" role="status">{endMessage(ending)}</p>
  {/if}
  <div class="replay-screen" hidden={phase !== "ready"}>
    <canvas bind:this={canvas} aria-label={t("replay.screen", { target: label })}></canvas>
  </div>
</section>

