<script lang="ts">
  // The observation of a session in progress (ADR-0045, section 5): the
  // recording is read as it grows, window after window, and shown at once.
  // Nothing goes back to the session. The core stops the observation when
  // the windows are no longer asked for: a page left hidden stops watching,
  // and the user is told that nobody watches any more.
  import { onDestroy, onMount } from "svelte";
  import { ApiError, FIRST_WINDOW, UNREACHABLE, supervision } from "./api";
  import type { LiveSession } from "./api";
  import type { CastPlayer, Feed } from "./cast-player.ts";
  import type { ReplayTerminal } from "./cast-terminal.ts";
  import Icon from "./Icon.svelte";
  import { refusalMessage, t } from "./i18n.svelte";
  import { screenReader } from "./prefs.svelte";
  import type { Ending, Player } from "./rdp/replay";
  import { nameOf, techOf } from "./targets";

  interface Props {
    session: LiveSession;
    onLeave: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onLeave, onFailure }: Props = $props();

  let dialog: HTMLDialogElement;
  let canvas = $state<HTMLCanvasElement | null>(null);
  let screen = $state<HTMLElement | null>(null);
  let terminal: ReplayTerminal | null = null;
  let player: CastPlayer | Player | null = null;
  let phase = $state<"waiting" | "catchingUp" | "live" | "over">("waiting");
  let shown = $state(false);
  let ending = $state<Ending | null>(null);
  let destroyed = false;
  /** The supervisor did something since the last window: only then does the
   *  next one count as an activity of theirs. */
  let acted = true;
  let past = false;

  const act = () => {
    acted = true;
  };

  async function start() {
    const [feeds, replay] = await Promise.all([import("./cast-player.ts"), import("./rdp/replay")]);
    const open = (): Feed =>
      feeds.liveFeed(
        (from) => {
          const background = !acted;
          acted = false;
          return supervision.watchWindow(session.id, from, background);
        },
        () => {
          past = true;
          if (phase === "catchingUp") {
            phase = "live";
          }
        },
        FIRST_WINDOW,
      );
    let opened: CastPlayer | Player;
    if (session.protocol === "ssh") {
      const terminals = await import("./cast-terminal.ts");
      terminal = await terminals.openReplayTerminal(screen!, screenReader());
      opened = await feeds.CastPlayer.start(terminal, open, true);
    } else {
      const wasm = await import("./client").then((m) => m.loadPlayer());
      opened = await replay.Player.create(
        canvas!,
        open,
        (first) => wasm.Replay.firstWindow(first),
        (width, height) => new wasm.RdpScreen(width, height),
        () => new wasm.EgfxScreen(),
      );
    }
    if (destroyed) {
      opened.close();
      terminal?.dispose();
      return;
    }
    player = opened;
    player.live = true;
    player.onEnd = finish;
    shown = true;
    phase = past ? "live" : "catchingUp";
    player.play();
  }

  function finish(end: Ending) {
    if (!destroyed && phase !== "over") {
      ending = end;
      phase = "over";
    }
  }

  onMount(async () => {
    dialog.showModal();
    try {
      await start();
    } catch (e) {
      if (destroyed) {
        return;
      }
      const code = e instanceof ApiError ? (onFailure(e) ?? e.code) : typeof e === "string" ? e : UNREACHABLE;
      finish({ complete: false, error: code });
    }
  });

  onDestroy(() => {
    destroyed = true;
    player?.close();
    terminal?.dispose();
    // The user is told at once; without this call, after the lease.
    supervision.unwatch(session.id).catch(() => {});
  });

  // A session cut short has no end mark in its recording (REC-E005).
  const over = $derived(ending !== null && (ending.error === undefined || ending.error === "REC-E005"));
</script>

<svelte:window onpointermove={act} onkeydown={act} />
<dialog class="replay" bind:this={dialog} onclose={onLeave} aria-labelledby="titre-observation">
  <div class="replay-top">
    <div class="pill">
      <button type="button" class="round" aria-label={t("watch.leave")} onclick={() => dialog.close()}>
        <Icon name="back" />
      </button>
      <h2 id="titre-observation">
        <span class="visually-hidden">{t("watch.title", { user: session.user })}, </span>{nameOf(session)}
      </h2>
      <span class="recorded">{session.user}</span>
      {#if phase === "live"}<span class="observed">{t("watch.live")}</span>{/if}
    </div>
  </div>
  <div class="replay-stage">
    {#if session.protocol === "ssh"}
      <div
        class="terminal-screen transcript-screen"
        class:unseen={!shown}
        bind:this={screen}
        role="region"
        aria-label={t("transcript.screen", { target: techOf(session) })}
      ></div>
    {:else}
      <div class="replay-screen" class:unseen={!shown}>
        <canvas bind:this={canvas} aria-label={t("replay.screen", { target: techOf(session) })}></canvas>
      </div>
    {/if}
  </div>
  <div class="replay-notes">
    <p class="mono">{techOf(session)}</p>
    <p role="status" data-state={phase}>
      {#if phase === "waiting"}
        {t("watch.waiting")}
      {:else if phase === "catchingUp"}
        {t("watch.catchingUp")}
      {:else if phase === "live"}
        {t("watch.told", { user: session.user })}
      {:else if over}
        {t("watch.ended")}
      {:else if ending?.error === "WEB-E005"}
        {t("watch.lapsed")}
      {:else}
        {t("watch.stopped")} {refusalMessage(ending?.error ?? UNREACHABLE)}
        <span class="code">({ending?.error})</span>
      {/if}
    </p>
  </div>
</dialog>
