<script lang="ts">
  // The replay of a sealed RDP or VNC recording (ADR-0023, § 7; ADR-0029,
  // section 10). The file is
  // fetched once (each fetch is recorded in the audit chain by the core),
  // then read and drawn in the browser.
  import { onDestroy, onMount } from "svelte";
  import { ApiError, UNREACHABLE, recording } from "./api";
  import type { AccessSession } from "./api";
  import { t } from "./i18n.svelte";
  import type { Ending, Player } from "./rdp/replay";
  import ReplayShell from "./ReplayShell.svelte";
  import { techOf } from "./targets";

  interface Props {
    session: AccessSession;
    /** The reason given by the audit role for the session of another
     *  user (plan M3, R8); `undefined` for the user's own. */
    reason?: string | undefined;
    onLeave: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, reason, onLeave, onFailure }: Props = $props();

  let canvas: HTMLCanvasElement;
  let player: Player | null = null;
  let phase = $state<"loading" | "ready" | "failed">("loading");
  let failure = $state<string | null>(null);
  let playing = $state(false);
  let position = $state(0);
  let speed = $state(1);
  let ending = $state<Ending | null>(null);
  let clock = $state<(ms: number) => string>(() => "");
  let destroyed = false;

  onMount(async () => {
    try {
      const [bytes, module, wasm] = await Promise.all([
        recording(session.id, reason),
        import("./rdp/replay"),
        import("./client").then((m) => m.loadPlayer()),
      ]);
      if (destroyed) {
        return;
      }
      clock = module.clock;
      player = new module.Player(
        canvas,
        () => new wasm.Replay(bytes),
        (width, height) => new wasm.RdpScreen(width, height),
        () => new wasm.EgfxScreen(),
      );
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
        ending = null;
        player.restart();
      }
      player.play();
    }
    playing = player.playing;
  }

  function restart() {
    ending = null;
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
  <div class="replay-screen" hidden={phase !== "ready"}>
    <canvas bind:this={canvas} aria-label={t("replay.screen", { target: techOf(session) })}></canvas>
  </div>
</ReplayShell>
