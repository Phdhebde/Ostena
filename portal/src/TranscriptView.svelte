<script lang="ts">
  // The replay of a sealed SSH transcript (ADR-0016, asciicast v2). The
  // transcript is fetched window after window from the route of the
  // recordings (each opening is recorded in the audit chain by the core,
  // plan M3, PR 14b), read as it comes and written at its time into a
  // terminal that only shows: the memory of the page stays bounded
  // whatever the size of the transcript. The markers of the
  // transcript (end of the shell, file operations) are listed as they are
  // played.
  import { onDestroy, onMount } from "svelte";
  import { ApiError, FIRST_WINDOW, UNREACHABLE, recordingWindow } from "./api";
  import type { AccessSession } from "./api";
  import type { CastPlayer, Marker } from "./cast-player.ts";
  import type { ReplayTerminal } from "./cast-terminal.ts";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import type { Ending } from "./rdp/replay";

  interface Props {
    session: AccessSession;
    /** The reason given by the audit role for the session of another
     *  user (plan M3, R8); `undefined` for the user's own. */
    reason?: string | undefined;
    screenReader?: boolean;
    onLeave: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, reason, screenReader = false, onLeave, onFailure }: Props = $props();

  const SPEEDS = [1, 2, 4, 8] as const;

  let screen: HTMLElement;
  let backButton: HTMLButtonElement;
  let terminal: ReplayTerminal | null = null;
  let player: CastPlayer | null = null;
  let phase = $state<"loading" | "ready" | "failed">("loading");
  let failure = $state<string | null>(null);
  let playing = $state(false);
  let position = $state(0);
  let speed = $state(1);
  let ending = $state<Ending | null>(null);
  let markers = $state<Marker[]>([]);
  let unreadable = $state(0);
  let command = $state<string | null>(null);
  let clock = $state<(ms: number) => string>(() => "");
  let destroyed = false;

  /** Markers kept on the page: the first ones, then a count. */
  const MAX_MARKERS = 500;
  let droppedMarkers = $state(0);

  const label = $derived(`${session.account}@${session.resource}`);
  const duration = $derived(
    session.closed_at === null ? null : Math.max(0, session.closed_at - session.opened_at) * 1000,
  );

  onMount(async () => {
    try {
      const [players, terminals, replay] = await Promise.all([
        import("./cast-player.ts"),
        import("./cast-terminal.ts"),
        import("./rdp/replay"),
      ]);
      if (destroyed) {
        return;
      }
      clock = replay.clock;
      terminal = await terminals.openReplayTerminal(screen, screenReader);
      if (destroyed) {
        terminal.dispose();
        return;
      }
      const opened = terminal;
      player = await players.CastPlayer.start(
        opened,
        () => players.windowFeed((from) => recordingWindow(session.id, from, reason), FIRST_WINDOW),
        session.recording === "sealed",
      );
      if (destroyed) {
        player.close();
        return;
      }
      command = player.header?.command ?? null;
      player.onProgress = (p) => {
        position = p;
        playing = player?.playing ?? false;
        unreadable = player?.unreadable ?? 0;
      };
      player.onMarker = (m) => {
        if (markers.length < MAX_MARKERS) {
          markers.push(m);
        } else {
          droppedMarkers += 1;
        }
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
    terminal?.dispose();
  });

  function toggle() {
    if (player === null) {
      return;
    }
    if (player.playing) {
      player.pause();
    } else {
      if (ending !== null) {
        restart();
      }
      player.play();
    }
    playing = player.playing;
  }

  function restart() {
    ending = null;
    markers = [];
    droppedMarkers = 0;
    player?.restart();
    playing = false;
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
    {#if command !== null}
      · {t("transcript.command")} <span class="mono">{command}</span>
    {/if}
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
    <button type="button" class="secondary" onclick={restart}>{t("replay.restart")}</button>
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
  {#if unreadable > 0}
    <p class="muted">{t("transcript.unreadable", { count: unreadable })}</p>
  {/if}
  <div
    class="terminal-screen transcript-screen"
    hidden={phase !== "ready"}
    bind:this={screen}
    role="region"
    aria-label={t("transcript.screen", { target: label })}
  ></div>
  {#if markers.length > 0}
    <section aria-labelledby="titre-marqueurs">
      <h2 id="titre-marqueurs">{t("transcript.markers")}</h2>
      <ol class="transcript-markers">
        {#each markers as m, i (i)}
          <li><span class="mono">{clock(m.at)}</span> <span class="mono">{m.label}</span></li>
        {/each}
      </ol>
      {#if droppedMarkers > 0}
        <p class="muted">{t("transcript.moreMarkers", { count: droppedMarkers })}</p>
      {/if}
    </section>
  {/if}
</section>
