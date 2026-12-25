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
  import { t } from "./i18n.svelte";
  import type { Ending } from "./rdp/replay";
  import { screenReader } from "./prefs.svelte";
  import ReplayShell from "./ReplayShell.svelte";
  import { techOf } from "./targets";

  interface Props {
    session: AccessSession;
    /** The reason given by the audit role for the session of another
     *  user (plan M3, R8); `undefined` for the user's own. */
    reason?: string | undefined;
    /** Where the replay opens, ms: a result of the search (ADR-0046). */
    from?: number;
    onLeave: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, reason, from = 0, onLeave, onFailure }: Props = $props();

  let screen: HTMLElement;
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
      terminal = await terminals.openReplayTerminal(screen, screenReader());
      if (destroyed) {
        terminal.dispose();
        return;
      }
      const opened = terminal;
      player = await players.CastPlayer.start(
        opened,
        () => players.windowFeed((at) => recordingWindow(session.id, at, reason), FIRST_WINDOW),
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
      player.skipTo(from);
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

  function changeSpeed(next: number) {
    speed = next;
    player?.setSpeed(next);
  }
</script>

<ReplayShell
  {session}
  {phase}
  {failure}
  {playing}
  {position}
  {speed}
  {ending}
  {clock}
  onToggle={toggle}
  onRestart={restart}
  onSpeed={changeSpeed}
  {onLeave}
>
  <div
    class="terminal-screen transcript-screen"
    hidden={phase !== "ready"}
    bind:this={screen}
    role="region"
    aria-label={t("transcript.screen", { target: techOf(session) })}
  ></div>
  {#snippet notes()}
    {#if command !== null}
      <p>{t("transcript.command")} <span class="mono">{command}</span></p>
    {/if}
    {#if unreadable > 0}
      <p>{t("transcript.unreadable", { count: unreadable })}</p>
    {/if}
    {#if markers.length > 0}
      <details>
        <summary>{t("transcript.markers", { count: markers.length + droppedMarkers })}</summary>
        <ol class="transcript-markers">
          {#each markers as m, i (i)}
            <li><span class="mono">{clock(m.at)}</span> <span class="mono">{m.label}</span></li>
          {/each}
        </ol>
        {#if droppedMarkers > 0}
          <p>{t("transcript.moreMarkers", { count: droppedMarkers })}</p>
        {/if}
      </details>
    {/if}
  {/snippet}
</ReplayShell>
