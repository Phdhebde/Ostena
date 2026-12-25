<script lang="ts">
  // A session of the portal: a terminal (ADR-0020), an RDP desktop
  // (ADR-0019), a VNC desktop (ADR-0029) or the isolated browser of a web
  // application (ADR-0013). The module of the protocol is
  // loaded here, on demand. The view stays in the page while the user is
  // elsewhere in the portal (`front` false): the session goes on.
  import { onDestroy, onMount, tick } from "svelte";
  import type { AccessGrant, Desktop } from "./api";
  import type { Ending } from "./gateway";
  import { endingMessage, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { keyboardLayout, screenReader } from "./prefs.svelte";
  import FilesDialog from "./FilesDialog.svelte";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import SessionPill from "./SessionPill.svelte";
  import SignInPanel from "./SignInPanel.svelte";
  import { isAddress } from "./signin";
  import type { Target } from "./targets";
  import { desktopSize, techOf } from "./targets";

  interface Handle {
    close: () => void;
    focus: () => void;
    /** An isolated browser: the files that the application asked for. */
    give?: (files: File[]) => void;
    dispose: () => void;
  }
  interface Props {
    target: Target;
    grant: AccessGrant;
    desktop: Desktop | null;
    front: boolean;
    onOpen: () => void;
    /** The end of the session; `left` when the user closed it. */
    onEnd: (ending: Ending, left: boolean) => void;
    onAside: () => void;
    onAgain: () => void;
    onLeave: () => void;
  }
  let { target, grant, desktop, front, onOpen, onEnd, onAside, onAgain, onLeave }: Props = $props();

  let screen = $state<HTMLElement | null>(null);
  let canvas = $state<HTMLCanvasElement | null>(null);
  let pill = $state<SessionPill | null>(null);
  let title = $state<HTMLElement | null>(null);
  let handle: Handle | null = null;
  let phase = $state<"opening" | "open" | "ended">("opening");
  /** The connection is lost, the agent holds the session: the page finds
   *  it again by itself (ADR-0041, section 9). */
  let away = $state(false);
  let ending = $state<Ending | null>(null);
  /** The last message of a supervisor, until the user hides it. */
  let notice = $state<string | null>(null);
  /** The machine is joined to Entra ID: where the user signs in, until the
   *  first image (ADR-0049). */
  let signIn = $state<{ address: string; answer: (text: string) => void } | null>(null);
  /** The application asks for files. */
  let wanted = $state<{ multiple: boolean } | null>(null);
  /** The file under way. */
  let passing = $state<{ name: string; sending: boolean } | null>(null);
  /** Supervisors observing the session now. */
  let observers = $state(0);
  /** Nobody watches a session that needs a supervisor: the agent drops
   *  what is typed (ADR-0045, section 7). */
  let held = $derived(grant.supervised === true && observers === 0 && phase === "open");
  let size = $state<{ width: number; height: number } | null>(null);
  let deadline = $state(0);
  const opened: Record<Target["protocol"], Key> = {
    ssh: "terminal.open",
    rdp: "desktop.open",
    vnc: "desktop.open",
    web: "isolated.open",
  };
  let destroyed = false;
  let quitting = false;

  const events = {
    escape: () => pill?.focus(),
    onOpen: () => {
      deadline = Date.now() + grant.max_session_secs * 1000;
      phase = "open";
      onOpen();
      // Hidden until now: the keyboard once it is shown.
      void tick().then(() => {
        if (front && signIn === null) {
          handle?.focus();
        }
      });
    },
    onAway: () => {
      away = true;
    },
    onBack: () => {
      away = false;
      void tick().then(() => {
        if (front) {
          handle?.focus();
        }
      });
    },
    // The keyboard stays with the session: the message is only announced.
    onNotice: (text: string) => {
      notice = text;
    },
    onObserved: (count: number) => {
      observers = count;
    },
    onEnd: (end: Ending) => finish(end),
  };

  function finish(end: Ending) {
    if (phase === "ended" || destroyed) {
      return;
    }
    ending = end;
    away = false;
    phase = "ended";
    onEnd(end, quitting);
    void tick().then(() => title?.focus());
  }

  async function start(): Promise<Handle> {
    if (target.protocol === "ssh") {
      const { openTerminal } = await import("./terminal");
      return openTerminal(screen!, grant.grant, { ...events, screenReader: screenReader() });
    }
    if (target.protocol === "vnc" || target.protocol === "web") {
      const { openVnc } = await import("./vnc/desktop");
      return openVnc(canvas!, grant.grant, {
        ...events,
        ...(target.protocol === "web" ? { fit: desktopSize } : {}),
        onFiles: (multiple) => {
          wanted = { multiple };
        },
        onPassing: (file) => {
          passing = file;
        },
        onSize: (width, height) => {
          size = { width, height };
        },
      });
    }
    const { openDesktop } = await import("./rdp/desktop");
    return openDesktop(canvas!, grant.grant, {
      ...events,
      layout: await keyboardLayout(),
      onSignIn: (address, answer) => {
        if (isAddress(address)) {
          signIn = { address, answer };
        }
      },
      onDrawn: () => {
        if (signIn !== null) {
          signIn = null;
          void tick().then(() => handle?.focus());
        }
      },
    });
  }

  onMount(async () => {
    try {
      handle = await start();
      if (destroyed) {
        handle.dispose();
      }
    } catch {
      finish({ reason: 0, code: target.protocol === "ssh" ? "PORTAL-E003" : "PORTAL-E006" });
    }
  });

  onDestroy(() => {
    destroyed = true;
    handle?.dispose();
  });

  // Back in front: the keyboard goes to the session again.
  $effect(() => {
    if (front && phase === "open" && signIn === null) {
      void tick().then(() => handle?.focus());
    }
  });

  function give(files: File[]) {
    wanted = null;
    handle?.give?.(files);
    handle?.focus();
  }

  function hideNotice() {
    notice = null;
    handle?.focus();
  }

  function quit() {
    quitting = true;
    handle?.close();
  }

  const endTitle = (reason: number) =>
    t(((reason >= 1 && reason <= 4) || reason === 9 ? `ending.title.${reason}` : "ending.title.0") as Key);
</script>

<section
  class={`session ${front && phase !== "opening" ? "front" : ""}`}
  inert={!front || phase === "opening"}
  aria-label={t("session.region", { name: target.name })}
>
  <p class="visually-hidden status" role="status" data-state={away ? "away" : phase}>
    {#if away}
      {t("session.away")} {t("session.awayHint")}
    {:else if phase === "open"}
      {t(opened[target.protocol])}
    {:else if ending}
      {endingMessage(ending.reason)}
    {/if}
  </p>
  <!-- The pill shows it as long as it lasts; this only announces it. -->
  <p class="visually-hidden" role="alert">
    {observers > 0 && phase === "open" ? t("session.observedLong") : ""}
  </p>
  <div class="supervisor-zone" role="alert">
    {#if held && !away}
      <div class="supervisor-notice held">
        <p><strong>{t("session.held")}</strong> {t("session.heldLong")}</p>
      </div>
    {/if}
    {#if passing !== null && phase === "open"}
      <div class="supervisor-notice held" aria-hidden="true">
        <p>{t(passing.sending ? "files.sending" : "files.receiving", { name: passing.name })}</p>
      </div>
    {/if}
    {#if notice !== null && phase === "open"}
      <div class="supervisor-notice">
        <p><strong>{t(target.protocol === "web" ? "session.noticeIsolated" : "session.notice")}</strong> <bdi>{notice}</bdi></p>
        <button type="button" class="round" aria-label={t("notice.dismiss")} onclick={hideNotice}><Icon name="close" /></button>
      </div>
    {/if}
  </div>
  <p class="visually-hidden" role="status">
    {passing === null ? "" : t(passing.sending ? "files.sending" : "files.receiving", { name: passing.name })}
  </p>
  {#if wanted !== null && phase === "open"}
    <FilesDialog name={target.name} multiple={wanted.multiple} onChosen={give} />
  {/if}
  {#if phase === "ended" && ending}
    <div class="end">
      <Ring kind="drawn" />
      <h1 bind:this={title} tabindex="-1">{endTitle(ending.reason)}</h1>
      <p class="lead">{target.name}. {endingMessage(ending.reason)}</p>
      {#if ending.code}
        <p>{refusalMessage(ending.code)} <span class="code">({ending.code})</span></p>
      {/if}
      <div class="actions centred">
        <button type="button" onclick={onAgain}>{t("session.again")}</button>
        <button type="button" class="secondary" onclick={onLeave}>{t("session.elsewhere")}</button>
      </div>
    </div>
  {:else if phase === "open"}
    <SessionPill bind:this={pill} {target} {deadline} {observers} onQuit={quit} {onAside} onResume={() => handle?.focus()} />
    {#if signIn !== null}
      <SignInPanel address={signIn.address} name={target.name} account={target.account} onAnswer={signIn.answer} />
    {/if}
    {#if away}
      <div class="away" aria-hidden="true">
        <Ring />
        <p>{t("session.away")}</p>
        <p class="hint">{t("session.awayHint")}</p>
      </div>
    {/if}
  {/if}
  {#if target.protocol === "ssh"}
    <div class="terminal-screen" hidden={phase === "ended"} inert={away} bind:this={screen}></div>
  {:else}
    <div class="desktop-screen" hidden={phase === "ended"} inert={away || signIn !== null}>
      <canvas
        bind:this={canvas}
        width={desktop?.width ?? 640}
        height={desktop?.height ?? 480}
        data-width={size?.width}
        data-height={size?.height}
        aria-label={t(target.protocol === "web" ? "isolated.label" : "desktop.label", { label: techOf(target) })}
      ></canvas>
    </div>
  {/if}
</section>
