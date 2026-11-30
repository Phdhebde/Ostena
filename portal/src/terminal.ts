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
import type { ITheme } from "@xterm/xterm";
import { loadClient } from "./client";
import { withConstructableStyles } from "./constructable";
import themes from "./terminal-theme.json";
import {
  Client,
  closeType,
  errorType,
  helloAckType,
  terminalOutputType,
} from "./wasm/ostena_web_client.js";

/** The sub-protocol of the frames (the core selects only this one). */
const FRAME_PROTOCOL = "ostena-frame.v1";
/** Prefix of the sub-protocol carrying the grant (never in the URL). */
const GRANT_PREFIX = "ostena-grant.";
/** Close reason sent when the user closes the terminal. */
const CLOSE_BY_USER = 1;
/** Above this much unsent data, frames wait for the socket to drain. */
const HIGH_WATER = 64 * 1024;
/** Largest input given to the client in one call (its own limit). */
const MAX_INPUT = 64 * 1024;
/** How long the agent may take to end the session the user closed. */
const CLOSE_DELAY_MS = 5000;
/** Local close reason: the WebSocket ended without a Close frame. */
export const LOST = 0;

/** How a terminal session ended. */
export interface Ending {
  /** The reason of the agent's Close frame, `LOST` without one. */
  reason: number;
  /** The stable code given by the core when it closed the WebSocket. */
  code: string | null;
}

export interface TerminalOptions {
  /** The xterm.js screen reader mode (a user preference). */
  screenReader: boolean;
  /** Called on Ctrl+Alt+Shift+F12, which gives the focus back to the
   *  portal (RGAA 12.9: the terminal takes Tab). */
  escape: () => void;
  /** Called once the gateway accepted the session (HelloAck). */
  onOpen: () => void;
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

const CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;

function dark(): boolean {
  const forced = document.documentElement.dataset["theme"];
  if (forced === "dark" || forced === "light") {
    return forced === "dark";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function theme(): ITheme {
  return dark() ? themes.dark : themes.light;
}

function gatewayUrl(): string {
  const url = new URL("/api/v1/gateway", window.location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return url.toString();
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
    theme: theme(),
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
  const socket = new WebSocket(gatewayUrl(), [FRAME_PROTOCOL, GRANT_PREFIX + grant]);
  socket.binaryType = "arraybuffer";
  const encoder = new TextEncoder();
  let ready = false;
  let ended = false;
  let reason = LOST;
  let drain: number | undefined;

  const schemes = window.matchMedia("(prefers-color-scheme: dark)");
  const retheme = () => {
    term.options.theme = theme();
  };
  schemes.addEventListener("change", retheme);
  // A theme forced from the portal's menu.
  window.addEventListener("ostena-theme", retheme);
  const observer = new ResizeObserver(() => {
    if (!ended) {
      fit.fit();
    }
  });
  observer.observe(element);

  function finish(code: string | null) {
    if (ended) {
      return;
    }
    ended = true;
    window.clearTimeout(drain);
    observer.disconnect();
    schemes.removeEventListener("change", retheme);
    window.removeEventListener("ostena-theme", retheme);
    term.options.disableStdin = true;
    term.options.cursorBlink = false;
    client.free();
    options.onEnd({ reason, code });
  }

  // Sends the queued frames while the socket keeps up; the rest stays in
  // the client's queue until the socket drains: a large paste never
  // floods the WebSocket.
  function flush() {
    if (ended || socket.readyState !== WebSocket.OPEN) {
      return;
    }
    window.clearTimeout(drain);
    drain = undefined;
    try {
      while (socket.bufferedAmount < HIGH_WATER) {
        const frame = client.nextFrame();
        if (frame === undefined) {
          return;
        }
        socket.send(frame as Uint8Array<ArrayBuffer>);
      }
    } catch {
      socket.close();
      return;
    }
    drain = window.setTimeout(flush, 10);
  }

  function input(bytes: Uint8Array) {
    if (!ready || ended) {
      return;
    }
    try {
      for (let at = 0; at < bytes.length; at += MAX_INPUT) {
        client.input(bytes.subarray(at, at + MAX_INPUT));
      }
    } catch {
      socket.close();
      return;
    }
    flush();
  }

  function resize(cols: number, rows: number) {
    if (!ready || ended) {
      return;
    }
    try {
      client.resize(cols, rows);
    } catch {
      return;
    }
    flush();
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

  socket.addEventListener("open", () => {
    try {
      client.hello();
    } catch {
      socket.close();
      return;
    }
    flush();
  });
  socket.addEventListener("message", (event: MessageEvent<ArrayBuffer>) => {
    if (ended || !(event.data instanceof ArrayBuffer)) {
      return;
    }
    let type: number;
    try {
      type = client.receive(new Uint8Array(event.data));
    } catch {
      // A frame refused by the client: the session cannot go on.
      reason = 6;
      socket.close();
      return;
    }
    if (type === terminalOutputType()) {
      term.write(client.takeData());
    } else if (type === helloAckType()) {
      ready = true;
      // The agent opens the pty at this size.
      resize(term.cols, term.rows);
      options.onOpen();
    } else if (type === closeType()) {
      reason = client.lastCode();
    } else if (type === errorType()) {
      // An Error is followed by the Close that ends the session.
    }
  });
  socket.addEventListener("close", (event: CloseEvent) => {
    finish(CODE.test(event.reason) ? event.reason : null);
  });

  return {
    close: () => {
      if (ended) {
        return;
      }
      if (ready) {
        try {
          client.close(CLOSE_BY_USER);
          flush();
          reason = CLOSE_BY_USER;
          window.setTimeout(() => socket.close(), CLOSE_DELAY_MS);
        } catch {
          socket.close();
        }
      } else {
        socket.close();
      }
    },
    focus: () => term.focus(),
    dispose: () => {
      if (!ended) {
        socket.close();
      }
      finish(null);
      term.dispose();
    },
  };
}
