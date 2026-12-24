// The connection of a session of the portal to the gateway (ADR-0020, § 4;
// ADR-0041, § 9), shared by the terminal and the desktops: the WebSocket,
// the frames of ostena-web-client, and the reconnection.
//
// A session the agent holds goes on over another connection when this one
// is lost, to the same core or to the one that took over. The page shows a
// ticket of a single use, drawn here and known by this page only: it stays
// in memory (neither URL nor storage) and leaves in a sub-protocol of the
// WebSocket, as the grant. The core also asks for the cookie of the same
// login session. The frames that crossed the loss leave again as they were:
// the numbers of ostena-frame let neither end apply one twice.

/** The sub-protocol of the frames (the core selects only this one). */
const FRAME_PROTOCOL = "ostena-frame.v1";
/** Prefixes of the sub-protocols carrying the grant, the ticket shown and
 *  the ticket of the next resumption. */
const GRANT_PREFIX = "ostena-grant.";
const RESUME_PREFIX = "ostena-resume.";
const TICKET_PREFIX = "ostena-ticket.";
/** Close reason sent when the user ends the session. */
const CLOSE_BY_USER = 1;
/** Close reason of a frame refused by the client. */
const CLOSE_REFUSED = 6;
/** Local close reason: the WebSocket ended without a Close frame. */
export const LOST = 0;
/** Close code: this page leaves the connection, not the session. */
const LEAVING = 4001;
/** Close codes after which the session is over: an orderly end, a protocol
 *  error, a stall (4003), a resumption refused for good (4004). */
const FINAL = new Set([1000, 1002, 1003, 1007, 1008, 1009, 1011, 4003, 4004]);
/** The code of a ticket the core does not know, or no longer. */
const UNKNOWN_TICKET = "GTW-E008";
/** Above this much unsent data, frames wait for the socket to drain. */
const HIGH_WATER = 64 * 1024;
/** How long the agent may take to end the session the user closed. */
const CLOSE_DELAY_MS = 5000;
/** An acknowledgement leaves this long after the first frame it covers. */
const ACK_MS = 200;
/** A Ping leaves after this long without a frame; the connection is lost
 *  when nothing answers it. */
export const PING_MS = 5000;
export const PONG_MS = 7000;
/** How long one attempt to resume may take. */
export const ATTEMPT_MS = 5000;
/** Between two attempts. */
const DELAYS_MS = [100, 250, 500, 1000, 2000];
/** No agent holds a session longer (300 s at most). */
export const GIVE_UP_MS = 310_000;

const CODE = /^[A-Z]{2,5}-E[0-9]{3}$/;

/** How a session ended. */
export interface Ending {
  /** The reason of the agent's Close frame, `LOST` without one. */
  reason: number;
  /** The stable code given by the core when it closed the WebSocket. */
  code: string | null;
}

/** What the link needs from the protocol core (Client). */
export interface LinkClient {
  nextFrame(): Uint8Array | undefined;
  receive(message: Uint8Array): number;
  lastCode(): number;
  close(reason: number): void;
  ping(token: bigint): void;
  resumable(): boolean;
  resume(): Uint8Array;
  acknowledge(): void;
}

/** The frame types the link looks at. */
export interface LinkTypes {
  helloAck: number;
  close: number;
  resume: number;
}

export interface LinkEvents {
  /** Queues the Hello of the session. */
  hello: () => void;
  /** The gateway accepted the session (HelloAck). */
  open: () => void;
  /** Any other frame, checked by the client; throws to refuse it. */
  frame: (type: number) => void;
  /** The connection is lost, the session goes on: no input until `back`. */
  away: () => void;
  back: () => void;
  /** Called once: the session is over. */
  end: (ending: Ending) => void;
}

/** 256 random bits, in base64url. */
export function drawTicket(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function gatewaySocket(protocols: string[]): WebSocket {
  const url = new URL("/api/v1/gateway", window.location.href);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return new WebSocket(url.toString(), protocols);
}

export class GatewayLink {
  private readonly client: LinkClient;
  private readonly types: LinkTypes;
  private readonly events: LinkEvents;
  private readonly connect: (protocols: string[]) => WebSocket;
  private socket: WebSocket | null = null;
  private state: "opening" | "live" | "away" | "ended" = "opening";
  private quitting = false;
  private reason = LOST;
  /** The ticket the core knows, and the one to put in its place: it may
   *  already have, if an attempt with both `tried` ended without answer. */
  private ticket = "";
  private next = drawTicket();
  private tried = false;
  private attempts = 0;
  private since = 0;
  /** When the last frame came, and the Ping without answer left. */
  private heard = 0;
  private pinged = 0;
  private token = 0n;
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(
    client: LinkClient,
    types: LinkTypes,
    grant: string,
    events: LinkEvents,
    connect: (protocols: string[]) => WebSocket = gatewaySocket,
  ) {
    this.client = client;
    this.types = types;
    this.events = events;
    this.connect = connect;
    this.open([GRANT_PREFIX + grant, TICKET_PREFIX + this.next], () => {
      this.events.hello();
      this.flush();
    });
  }

  /** Whether the session takes inputs. */
  get live(): boolean {
    return this.state === "live" && !this.quitting;
  }

  get ended(): boolean {
    return this.state === "ended";
  }

  /** Queues what the user did, and sends it. Nothing is queued while the
   *  connection is lost: an input never waits for a screen not seen. */
  send(action: () => void) {
    if (this.live) {
      this.queue(action);
    }
  }

  /** Queues frames even while the connection is lost (keys released,
   *  frames drawn). */
  queue(action: () => void) {
    if (this.state !== "live" && this.state !== "away") {
      return;
    }
    try {
      action();
    } catch {
      this.refuse();
      return;
    }
    this.flush();
  }

  /** Sends the queued frames while the socket keeps up; the rest stays in
   *  the client until the socket drains: a large paste never floods it. */
  flush() {
    const socket = this.socket;
    if (this.ended || socket === null || socket.readyState !== WebSocket.OPEN) {
      return;
    }
    this.clear("drain");
    try {
      while (socket.bufferedAmount < HIGH_WATER) {
        const frame = this.client.nextFrame();
        if (frame === undefined) {
          return;
        }
        socket.send(frame as Uint8Array<ArrayBuffer>);
      }
    } catch {
      this.refuse();
      return;
    }
    this.after("drain", 10, () => this.flush());
  }

  /** Ends the session: a Close frame, then the socket. */
  close() {
    if (this.ended || this.quitting) {
      return;
    }
    this.quitting = true;
    if (this.state !== "live") {
      // Without a connection, the agent ends it with its grace.
      this.reason = this.state === "away" ? CLOSE_BY_USER : LOST;
      this.finish(null);
      return;
    }
    try {
      this.client.close(CLOSE_BY_USER);
    } catch {
      this.finish(null);
      return;
    }
    this.reason = CLOSE_BY_USER;
    this.flush();
    this.after("close", CLOSE_DELAY_MS, () => this.finish(null));
  }

  /** Ends the session at once, without waiting for the agent. */
  finish(code: string | null) {
    if (this.ended) {
      return;
    }
    this.state = "ended";
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
    const socket = this.socket;
    this.socket = null;
    socket?.close();
    this.ticket = "";
    this.next = "";
    this.events.end({ reason: this.reason, code });
  }

  private clear(name: string) {
    clearTimeout(this.timers.get(name));
    this.timers.delete(name);
  }

  private after(name: string, delay: number, action: () => void) {
    this.clear(name);
    this.timers.set(
      name,
      setTimeout(() => {
        this.timers.delete(name);
        action();
      }, delay),
    );
  }

  /** A frame refused by the client: the session cannot go on. */
  private refuse() {
    this.reason = CLOSE_REFUSED;
    this.finish(null);
  }

  private open(protocols: string[], ready: () => void) {
    const socket = this.connect([FRAME_PROTOCOL, ...protocols]);
    socket.binaryType = "arraybuffer";
    this.socket = socket;
    socket.addEventListener("open", () => {
      if (socket !== this.socket) {
        return;
      }
      try {
        ready();
      } catch {
        this.refuse();
      }
    });
    socket.addEventListener("message", (event: MessageEvent<ArrayBuffer>) => {
      if (socket === this.socket && event.data instanceof ArrayBuffer) {
        this.message(new Uint8Array(event.data));
      }
    });
    socket.addEventListener("close", (event: CloseEvent) => {
      if (socket === this.socket) {
        this.closed(event.code, CODE.test(event.reason) ? event.reason : null);
      }
    });
  }

  private message(data: Uint8Array) {
    try {
      const type = this.client.receive(data);
      if (type === this.types.helloAck) {
        this.state = "live";
        this.ticket = this.next;
        this.next = drawTicket();
        this.events.open();
      } else if (type === this.types.resume) {
        this.resumed();
      } else {
        if (type === this.types.close) {
          this.reason = this.client.lastCode();
          this.quitting = true;
        }
        this.events.frame(type);
      }
    } catch {
      this.refuse();
      return;
    }
    if (this.ended) {
      return;
    }
    this.heard = Date.now();
    this.pinged = 0;
    if (this.client.resumable()) {
      if (!this.timers.has("ack")) {
        this.after("ack", ACK_MS, () => {
          this.queue(() => this.client.acknowledge());
        });
      }
      if (!this.timers.has("beat")) {
        this.after("beat", PING_MS, () => this.beat());
      }
    }
    this.flush();
  }

  /** Asks an idle connection whether it still is there. A hidden page runs
   *  its timers late: an answer that came was handled before this one. */
  private beat() {
    const idle = Date.now() - this.heard;
    if (this.pinged !== 0) {
      this.socket?.close(LEAVING);
      this.lost();
    } else if (idle < PING_MS) {
      this.after("beat", PING_MS - idle, () => this.beat());
    } else {
      this.token += 1n;
      this.pinged = Date.now();
      this.after("beat", PONG_MS, () => this.beat());
      this.queue(() => this.client.ping(this.token));
    }
  }

  private closed(code: number, reason: string | null) {
    if (this.state === "away" && code === 4004 && reason === UNKNOWN_TICKET && this.tried) {
      // The answer to an earlier attempt was lost: the core has the other.
      this.ticket = this.next;
      this.next = drawTicket();
      this.tried = false;
      this.retry();
      return;
    }
    const alive = this.state === "live" || this.state === "away";
    if (!alive || this.quitting || FINAL.has(code) || !this.client.resumable()) {
      this.finish(reason);
      return;
    }
    this.lost();
  }

  /** The connection is lost, or an attempt failed. */
  private lost() {
    this.socket = null;
    for (const name of ["drain", "ack", "beat", "attempt"]) {
      this.clear(name);
    }
    if (this.state === "live") {
      this.state = "away";
      this.since = Date.now();
      this.attempts = 0;
      this.tried = false;
      this.events.away();
    } else {
      this.tried = true;
    }
    if (this.quitting || Date.now() - this.since > GIVE_UP_MS) {
      this.finish(null);
      return;
    }
    this.retry();
  }

  private retry() {
    this.socket = null;
    this.clear("attempt");
    const delay = DELAYS_MS[Math.min(this.attempts, DELAYS_MS.length - 1)] ?? 0;
    this.attempts += 1;
    // Not every page at the same time on the core that takes over.
    this.after("retry", delay + Math.random() * delay, () => this.attempt());
  }

  private attempt() {
    this.after("attempt", ATTEMPT_MS, () => {
      this.socket?.close(LEAVING);
      this.lost();
    });
    this.open([RESUME_PREFIX + this.ticket, TICKET_PREFIX + this.next], () => {
      this.socket?.send(this.client.resume() as Uint8Array<ArrayBuffer>);
    });
  }

  private resumed() {
    this.clear("attempt");
    this.ticket = this.next;
    this.next = drawTicket();
    this.state = "live";
    this.events.back();
  }
}
