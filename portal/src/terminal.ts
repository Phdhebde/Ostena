// The SSH terminal of the portal (ADR-0020, § 4): xterm.js over the
// WebSocket of the gateway, the frames encoded by ostena-web-client (v2
// terminal frames, ADR-0006). Loaded on demand when a terminal opens: the
// login page never downloads xterm.js nor JetBrains Mono.
//
// Nothing is decided here: the core grants, the agent connects the target,
// records the transcript and applies the limits. A paste is terminal input,
// as in a native client (SSH rights have no clipboard function).
import "@xterm/xterm/css/xterm.css";
import "./terminal.css";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { loadClient } from "./client";
import { withConstructableStyles } from "./constructable";
import { GatewayLink } from "./gateway";
import type { Ending } from "./gateway";
import themes from "./terminal-theme.json";
import {
  Client,
  closeType,
  helloAckType,
  noticeType,
  observerPresenceType,
  resumeType,
  terminalOutputType,
} from "./wasm/ostena_web_client.js";

/** Largest input given to the client in one call (its own limit). */
const MAX_INPUT = 64 * 1024;
export interface TerminalOptions {
  /** The xterm.js screen reader mode (a user preference). */
  screenReader: boolean;
  /** Called on Ctrl+Alt+Shift+F12, which gives the focus back to the
   *  portal (RGAA 12.9: the terminal takes Tab). */
  escape: () => void;
  /** Called once the gateway accepted the session (HelloAck). */
  onOpen: () => void;
  /** The connection is lost, the session goes on: no input until it is
   *  back. */
  onAway: () => void;
  onBack: () => void;
  /** A message of a supervisor to the user (ADR-0045). */
  onNotice: (text: string) => void;
  /** How many supervisors observe the session (ADR-0045). */
  onObserved: (observers: number) => void;
  /** Called once, when the session ends. */
  onEnd: (ending: Ending) => void;
}

/** An open terminal. */
export interface TerminalHandle {
  /** Ends the session (a Close frame, then the socket). */
  close: () => void;
  /** Gives the keyboard focus to the terminal. */
  focus: () => void;
  /** Removes the terminal from the page (after its end, or to leave). */
  dispose: () => void;
}

/** Opens a terminal in `element` for the session that `grant` allows. */
export async function openTerminal(
  element: HTMLElement,
  grant: string,
  options: TerminalOptions,
): Promise<TerminalHandle> {
  await loadClient();
  // xterm.js measures the font when it opens: load it first.
  await document.fonts.load('15px "JetBrains Mono"');

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const term = new Terminal({
    fontFamily: '"JetBrains Mono", ui-monospace, monospace',
    fontSize: 15,
    theme: themes.session,
    cursorBlink: !reduced,
    scrollback: 5000,
    screenReaderMode: options.screenReader,
    // Links, OSC 52 and other host features stay off: the terminal only
    // shows bytes.
    allowProposedApi: false,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  withConstructableStyles(() => term.open(element));
  fit.fit();

  const client = new Client();
  const encoder = new TextEncoder();

  const link = new GatewayLink(
    client,
    { helloAck: helloAckType(), close: closeType(), resume: resumeType() },
    grant,
    {
      hello: () => client.hello(),
      open: () => {
        // The agent opens the pty at this size.
        resize(term.cols, term.rows);
        options.onOpen();
      },
      frame: (type) => {
        if (type === terminalOutputType()) {
          term.write(client.takeData());
        } else if (type === noticeType()) {
          options.onNotice(new TextDecoder().decode(client.takeData()));
        } else if (type === observerPresenceType()) {
          options.onObserved(client.lastCode());
        }
      },
      away: () => {
        term.options.disableStdin = true;
        options.onAway();
      },
      back: () => {
        term.options.disableStdin = false;
        // The window may have changed meanwhile.
        resize(term.cols, term.rows);
        options.onBack();
      },
      end: (ending) => {
        observer.disconnect();
        term.options.disableStdin = true;
        term.options.cursorBlink = false;
        client.free();
        options.onEnd(ending);
      },
    },
  );

  const observer = new ResizeObserver(() => {
    if (!link.ended) {
      fit.fit();
    }
  });
  observer.observe(element);

  function input(bytes: Uint8Array) {
    link.send(() => {
      for (let at = 0; at < bytes.length; at += MAX_INPUT) {
        client.input(bytes.subarray(at, at + MAX_INPUT));
      }
    });
  }

  function resize(cols: number, rows: number) {
    link.send(() => client.resize(cols, rows));
  }

  term.attachCustomKeyEventHandler((event) => {
    if (event.key === "F12" && event.ctrlKey && event.altKey && event.shiftKey) {
      if (event.type === "keydown") {
        options.escape();
      }
      return false;
    }
    return true;
  });
  term.onData((data) => input(encoder.encode(data)));
  // Bytes outside UTF-8 (some mouse reports): one byte per code unit.
  term.onBinary((data) => input(Uint8Array.from(data, (c) => c.charCodeAt(0) & 0xff)));
  term.onResize(({ cols, rows }) => resize(cols, rows));

  return {
    close: () => link.close(),
    focus: () => term.focus(),
    dispose: () => {
      link.finish(null);
      term.dispose();
    },
  };
}
