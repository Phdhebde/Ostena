// A VNC desktop of the portal (ADR-0029, section 9): the WebSocket of the
// gateway, the frames encoded by ostena-web-client, the screen painted from
// the bitmap updates of the agent by the WebAssembly module (RdpScreen, the
// same decoder as the bitmap fallback of RDP). Loaded on demand when a
// desktop opens.
//
// Nothing is decided here: the core grants, the agent joins the target
// with the account's secret (never in the browser), decodes its screen and
// applies the functions of the right (clipboard). The target imposes the
// size of the screen (DisplaySize): the canvas follows it.
//
// The isolated browser of a web application (ADR-0013) is displayed by the
// same module: whole JPEG images, at the size that this page asks for.
import "../rdp/desktop.css";
import { loadClient } from "../client";
import { GatewayLink } from "../gateway";
import type { Ending } from "../gateway";
import {
  Client,
  RdpScreen,
  clipboardTextType,
  closeType,
  displaySizeType,
  helloAckType,
  noticeType,
  observerPresenceType,
  resumeType,
} from "../wasm/ostena_web_client.js";
import { RdpClipboard } from "../rdp/clipboard";
import { pointerButtons, wheelUnits } from "../rdp/keymap";
import { drawChanged } from "../rdp/viewer";
import { HeldKeys } from "./keysym";
import { Painter } from "./painter";
import { Pictures } from "./pictures";

/** Graphics kind of the bitmap updates. */
const BITMAP = 2;
/** Graphics kind of the whole images. */
const IMAGE = 3;
/** Close reason of a frame refused by the page. */
const REFUSED = 6;
/** The window must rest this long before another size is asked for. */
const RESIZE_MS = 200;
/** The tile codecs bit of the Hello: the bitmaps are decoded in
 *  WebAssembly. */
const TILES = 4;

export interface VncOptions {
  /** Called on Ctrl+Alt+Shift+F12, which gives the focus back to the
   *  portal (the desktop takes every key, Tab included). */
  escape: () => void;
  onOpen: () => void;
  /** The size of the screen of the target, at the start and when it
   *  changes. */
  onSize: (width: number, height: number) => void;
  /** An isolated browser: the size the page gives it, asked again when the
   *  window changes. */
  fit?: () => { width: number; height: number };
  /** The connection is lost, the session goes on: no input until it is
   *  back. */
  onAway: () => void;
  onBack: () => void;
  /** A message of a supervisor to the user (ADR-0045). */
  onNotice: (text: string) => void;
  /** How many supervisors observe the session (ADR-0045). */
  onObserved: (observers: number) => void;
  onEnd: (ending: Ending) => void;
}

export interface VncHandle {
  close: () => void;
  focus: () => void;
  dispose: () => void;
}

/** Opens in `canvas` the VNC desktop that `grant` allows. */
export async function openVnc(
  canvas: HTMLCanvasElement,
  grant: string,
  options: VncOptions,
): Promise<VncHandle> {
  await loadClient();
  const ctx = canvas.getContext("2d", { alpha: false, desynchronized: true });
  if (ctx === null) {
    throw new Error("canvas 2D indisponible");
  }
  const client = new Client();
  let screen: RdpScreen | null = null;
  const clipboard = new RdpClipboard(client);
  const held = new HeldKeys();

  const send = (action: () => void) => link.send(action);

  const painter = new Painter(() => {
    return screen === null ? 0 : drawChanged(ctx, screen);
  });

  const pictures = new Pictures(
    (data) => createImageBitmap(new Blob([data as BlobPart], { type: "image/jpeg" })),
    (picture) => {
      // The size changes with the image, not before: no blank meanwhile.
      if (canvas.width !== picture.width || canvas.height !== picture.height) {
        canvas.width = picture.width;
        canvas.height = picture.height;
        options.onSize(picture.width, picture.height);
      }
      ctx.drawImage(picture, 0, 0);
    },
    () => {
      send(() => client.close(REFUSED));
    },
  );

  /** Asks for the size of the room the page has. */
  function ask() {
    const room = options.fit?.();
    if (room !== undefined) {
      send(() => client.displaySize(room.width, room.height));
    }
  }
  let resting: ReturnType<typeof setTimeout> | undefined;
  const resized = () => {
    clearTimeout(resting);
    resting = setTimeout(ask, RESIZE_MS);
  };

  function resize(width: number, height: number) {
    if (options.fit !== undefined) {
      return;
    }
    screen?.free();
    screen = new RdpScreen(width, height);
    canvas.width = width;
    canvas.height = height;
    options.onSize(width, height);
  }

  function key(event: KeyboardEvent) {
    if (event.key === "F12" && event.ctrlKey && event.altKey && event.shiftKey) {
      if (event.type === "keydown") {
        options.escape();
      }
      event.preventDefault();
      return;
    }
    event.preventDefault();
    if (!link.live) {
      return;
    }
    const type = event.type === "keydown" ? "keydown" : "keyup";
    // Ctrl+V or Shift+Insert: the user's clipboard first, then the keys.
    if (
      type === "keydown" &&
      ((event.ctrlKey && event.code === "KeyV") || (event.shiftKey && event.code === "Insert"))
    ) {
      void clipboard.paste().then(() => link.flush());
    }
    const sym = held.event(type, event.key, event.code);
    if (sym !== undefined) {
      send(() => client.keysym(sym, type === "keydown"));
    }
  }

  /** Releases the keys held when the focus leaves, or the connection:
   *  none stays down. */
  function release() {
    for (const sym of held.releaseAll()) {
      link.queue(() => client.keysym(sym, false));
    }
  }

  function position(event: MouseEvent): [number, number] {
    const box = canvas.getBoundingClientRect();
    const { width, height } = canvas;
    const x = ((event.clientX - box.left) * width) / Math.max(box.width, 1);
    const y = ((event.clientY - box.top) * height) / Math.max(box.height, 1);
    const clamp = (v: number, max: number) => Math.max(0, Math.min(max - 1, Math.round(v)));
    return [clamp(x, width), clamp(y, height)];
  }

  function pointer(event: PointerEvent) {
    const [x, y] = position(event);
    send(() => client.pointer(x, y, pointerButtons(event.buttons), 0, 0));
    if (event.type === "pointerdown") {
      canvas.focus();
      event.preventDefault();
    }
  }

  function wheel(event: WheelEvent) {
    event.preventDefault();
    const [x, y] = position(event);
    const buttons = pointerButtons(event.buttons);
    const dx = wheelUnits(event.deltaX, event.deltaMode);
    const dy = wheelUnits(event.deltaY, event.deltaMode);
    send(() => client.pointer(x, y, buttons, dx, dy));
  }

  const menu = (event: Event) => event.preventDefault();
  const focused = () => void clipboard.flush();
  canvas.tabIndex = 0;
  canvas.addEventListener("keydown", key);
  canvas.addEventListener("keyup", key);
  canvas.addEventListener("blur", release);
  canvas.addEventListener("focus", focused);
  canvas.addEventListener("pointerdown", pointer);
  canvas.addEventListener("pointerup", pointer);
  canvas.addEventListener("pointermove", pointer);
  canvas.addEventListener("wheel", wheel, { passive: false });
  canvas.addEventListener("contextmenu", menu);
  if (options.fit !== undefined) {
    window.addEventListener("resize", resized);
  }

  function ended(ending: Ending) {
    canvas.removeEventListener("keydown", key);
    canvas.removeEventListener("keyup", key);
    canvas.removeEventListener("blur", release);
    canvas.removeEventListener("focus", focused);
    canvas.removeEventListener("pointerdown", pointer);
    canvas.removeEventListener("pointerup", pointer);
    canvas.removeEventListener("pointermove", pointer);
    canvas.removeEventListener("wheel", wheel);
    canvas.removeEventListener("contextmenu", menu);
    window.removeEventListener("resize", resized);
    clearTimeout(resting);
    painter.stop();
    pictures.stop();
    client.free();
    screen?.free();
    screen = null;
    options.onEnd(ending);
  }

  const link = new GatewayLink(
    client,
    { helloAck: helloAckType(), close: closeType(), resume: resumeType() },
    grant,
    {
      hello: () => client.helloGraphics(TILES),
      open: () => {
        ask();
        options.onOpen();
      },
      frame: (type) => {
        const kind = client.graphicsKind();
        if (kind !== 0) {
          const data = client.takeGraphics();
          if (data !== undefined && kind === BITMAP && screen !== null) {
            screen.apply(data);
            painter.changed();
          } else if (data !== undefined && kind === IMAGE) {
            pictures.show(data);
          }
        } else if (type === displaySizeType()) {
          const size = client.lastSize();
          resize(size >>> 16, size & 0xffff);
        } else if (type === clipboardTextType()) {
          void clipboard.received();
        } else if (type === noticeType()) {
          options.onNotice(new TextDecoder().decode(client.takeData()));
        } else if (type === observerPresenceType()) {
          options.onObserved(client.lastCode());
        }
      },
      away: () => {
        release();
        options.onAway();
      },
      back: () => {
        options.onBack();
        // The window may have changed meanwhile.
        ask();
      },
      end: ended,
    },
  );

  return {
    close: () => link.close(),
    focus: () => canvas.focus(),
    dispose: () => link.finish(null),
  };
}
