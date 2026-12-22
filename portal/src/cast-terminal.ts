// The terminal of the transcript player (ADR-0016): xterm.js, loaded on
// demand with JetBrains Mono, as the live terminal (terminal.ts). It only
// shows: no input reaches it (its answers to the session's queries are
// dropped), no link, no clipboard, no host feature. The terminal takes the
// size recorded in the transcript, not the size of the page: the screen
// scrolls if it is larger.
import "@xterm/xterm/css/xterm.css";
import "./terminal.css";
import { Terminal } from "@xterm/xterm";
import type { ITheme } from "@xterm/xterm";
import type { CastScreen } from "./cast-player.ts";
import { withConstructableStyles } from "./constructable";
import themes from "./terminal-theme.json";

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

/** A replay terminal in the page. */
export interface ReplayTerminal extends CastScreen {
  dispose(): void;
}

/** Opens a replay terminal in `element`. */
export async function openReplayTerminal(
  element: HTMLElement,
  screenReader: boolean,
): Promise<ReplayTerminal> {
  await document.fonts.load('15px "JetBrains Mono"');
  const term = new Terminal({
    fontFamily: '"JetBrains Mono", ui-monospace, monospace',
    fontSize: 15,
    theme: theme(),
    cursorBlink: false,
    disableStdin: true,
    scrollback: 5000,
    screenReaderMode: screenReader,
    allowProposedApi: false,
  });
  withConstructableStyles(() => term.open(element));
  const schemes = window.matchMedia("(prefers-color-scheme: dark)");
  const retheme = () => {
    term.options.theme = theme();
  };
  schemes.addEventListener("change", retheme);
  window.addEventListener("ostena-theme", retheme);
  return {
    write: (data) => term.write(data),
    resize: (cols, rows) => term.resize(cols, rows),
    reset: () => term.reset(),
    dispose: () => {
      schemes.removeEventListener("change", retheme);
      window.removeEventListener("ostena-theme", retheme);
      term.dispose();
    },
  };
}
