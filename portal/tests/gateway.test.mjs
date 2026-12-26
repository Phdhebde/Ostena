// The connection of a session of the portal (src/gateway.ts): what is shown
// to the core, when a session is taken up again, when it is over. The
// frames themselves are tested in ostena-web-client; here a client that
// only counts. Node's own test runner, no dependency.
import { afterEach, beforeEach, mock, test } from "node:test";
import assert from "node:assert/strict";
import { ATTEMPT_MS, GIVE_UP_MS, GatewayLink, PING_MS, PONG_MS, drawTicket } from "../src/gateway.ts";

const TYPES = { helloAck: 1, close: 2, resume: 3 };
const DATA = 9;
const OPEN = 1;

class Socket extends EventTarget {
  readyState = 0;
  bufferedAmount = 0;
  sent = [];
  closedWith = undefined;
  constructor(protocols) {
    super();
    this.protocols = protocols;
  }
  accept() {
    this.readyState = OPEN;
    this.dispatchEvent(new Event("open"));
  }
  frame(type) {
    this.dispatchEvent(Object.assign(new Event("message"), { data: Uint8Array.of(type).buffer }));
  }
  end(code, reason = "") {
    this.readyState = 3;
    this.dispatchEvent(Object.assign(new Event("close"), { code, reason }));
  }
  send(data) {
    this.sent.push(String.fromCharCode(...data));
  }
  close(code) {
    this.readyState = 2;
    this.closedWith = code ?? "none";
  }
  /** The value of a sub-protocol, by its prefix. */
  shown(prefix) {
    return this.protocols.find((p) => p.startsWith(prefix))?.slice(prefix.length);
  }
}

class Client {
  queue = [];
  held = false;
  joining = false;
  nextFrame() {
    return this.joining ? undefined : this.queue.shift();
  }
  put(text) {
    this.queue.push(Uint8Array.from(text, (c) => c.charCodeAt(0)));
  }
  receive(message) {
    if (message[0] === 0xff) {
      throw new Error("FRM-E010");
    }
    if (message[0] === TYPES.resume) {
      this.joining = false;
    }
    return message[0];
  }
  lastCode() {
    return 2;
  }
  close(reason) {
    this.put(`close${reason}`);
  }
  ping() {
    this.put("ping");
  }
  resumable() {
    return this.held;
  }
  resume() {
    this.joining = true;
    return Uint8Array.from("resume", (c) => c.charCodeAt(0));
  }
  acknowledge() {}
}

function start({ held = true } = {}) {
  const client = new Client();
  const sockets = [];
  const log = [];
  const link = new GatewayLink(
    client,
    TYPES,
    "the.grant",
    {
      hello: () => client.put("hello"),
      open: () => log.push("open"),
      frame: (type) => log.push(type),
      away: () => log.push("away"),
      back: () => log.push("back"),
      end: ({ reason, code }) => log.push(`end ${reason} ${code}`),
    },
    (protocols) => {
      const socket = new Socket(protocols);
      sockets.push(socket);
      return socket;
    },
  );
  const last = () => sockets[sockets.length - 1];
  const opened = () => {
    last().accept();
    last().frame(TYPES.helloAck);
    client.held = held;
    last().frame(DATA);
  };
  return { client, sockets, log, link, last, opened };
}

beforeEach(() => {
  globalThis.WebSocket = { OPEN };
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
});
afterEach(() => mock.timers.reset());

/** Lets the next attempt leave (2 s and its jitter at most). */
function attempt(s) {
  const before = s.sockets.length;
  for (let i = 0; i < 41 && s.sockets.length === before; i += 1) {
    mock.timers.tick(100);
  }
  assert.equal(s.sockets.length, before + 1);
}

test("tickets are 256 random bits in base64url", () => {
  const drawn = new Set(Array.from({ length: 50 }, drawTicket));
  assert.equal(drawn.size, 50);
  for (const ticket of drawn) {
    assert.match(ticket, /^[A-Za-z0-9_-]{43}$/);
  }
});

test("a lost connection is found again, each ticket shown once", () => {
  const s = start();
  assert.deepEqual(s.last().protocols.slice(0, 2), ["ostena-frame.v1", "ostena-grant.the.grant"]);
  const first = s.last().shown("ostena-ticket.");
  s.opened();
  s.link.send(() => s.client.put("a"));
  assert.deepEqual(s.last().sent, ["hello", "a"]);

  s.last().end(1006);
  assert.deepEqual(s.log, ["open", DATA, "away"]);
  assert.equal(s.link.live, false);
  // An input of the user is dropped, a key released is not.
  s.link.send(() => s.client.put("b"));
  s.link.queue(() => s.client.put("up"));
  attempt(s);
  assert.equal(s.last().shown("ostena-resume."), first);
  assert.equal(s.last().shown("ostena-grant."), undefined);
  const second = s.last().shown("ostena-ticket.");
  assert.notEqual(second, first);
  s.last().accept();
  assert.deepEqual(s.last().sent, ["resume"], "nothing before the agent");
  s.last().frame(TYPES.resume);
  assert.deepEqual(s.last().sent, ["resume", "up"]);
  assert.equal(s.log.at(-1), "back");
  assert.equal(s.link.live, true);

  s.last().end(1001);
  attempt(s);
  assert.equal(s.last().shown("ostena-resume."), second);
  // What comes late from an old connection is ignored.
  s.sockets[0].frame(0xff);
  s.sockets[1].end(4004, "GTW-E009");
  assert.equal(s.link.ended, false);
});

test("an answer that was lost costs one more attempt, not the session", () => {
  const s = start();
  s.opened();
  s.last().end(1006);
  attempt(s);
  const [shown, next] = [s.last().shown("ostena-resume."), s.last().shown("ostena-ticket.")];
  s.last().accept();
  mock.timers.tick(ATTEMPT_MS);
  assert.equal(s.last().closedWith, 4001);
  attempt(s);
  // The same two: the core knows one or the other.
  assert.equal(s.last().shown("ostena-resume."), shown);
  assert.equal(s.last().shown("ostena-ticket."), next);
  s.last().accept();
  s.last().end(4004, "GTW-E008");
  attempt(s);
  assert.equal(s.last().shown("ostena-resume."), next);
  s.last().accept();
  s.last().end(4004, "GTW-E008");
  assert.equal(s.log.at(-1), "end 0 GTW-E008");
});

test("a ticket refused at once ends the session", () => {
  const s = start();
  s.opened();
  s.last().end(1006);
  attempt(s);
  s.last().accept();
  s.last().end(4004, "GTW-E008");
  assert.equal(s.log.at(-1), "end 0 GTW-E008");
  mock.timers.tick(GIVE_UP_MS);
  assert.equal(s.sockets.length, 2);
});

test("only a session the agent holds is resumed", () => {
  const s = start({ held: false });
  s.opened();
  s.last().end(1006);
  assert.deepEqual(s.log, ["open", DATA, "end 0 null"]);
  const before = start();
  before.last().accept();
  before.last().end(1008, "GTW-E003");
  assert.deepEqual(before.log, ["end 0 GTW-E003"]);
  // The agent refuses the target: accepted, then closed with its code.
  const refused = start();
  refused.last().accept();
  refused.last().end(4004, "SCP-E009");
  assert.deepEqual(refused.log, ["end 0 SCP-E009"]);
});

test("an end is an end", () => {
  for (const [code, reason] of [
    [1000, ""],
    [4003, "GTW-E004"],
    [4004, "POL-E004"],
  ]) {
    const s = start();
    s.opened();
    s.last().end(code, reason);
    assert.equal(s.log.at(-1), `end 0 ${reason || null}`);
  }
  // The Close frame of the agent, whatever the socket says after.
  const s = start();
  s.opened();
  s.last().frame(TYPES.close);
  s.last().end(1006);
  assert.equal(s.log.at(-1), "end 2 null");
  // A frame refused by the client.
  const refused = start();
  refused.opened();
  refused.last().frame(0xff);
  assert.equal(refused.log.at(-1), "end 6 null");
  assert.equal(refused.last().closedWith, "none");
});

test("not now: tried again, for a bounded time", () => {
  const s = start();
  s.opened();
  s.last().end(1006);
  for (let elapsed = 0; elapsed < GIVE_UP_MS + 10_000 && !s.link.ended; elapsed += 100) {
    if (s.last().readyState === 0) {
      s.last().accept();
      s.last().end(4005, "GTW-E010");
    }
    mock.timers.tick(100);
  }
  assert.equal(s.log.at(-1), "end 0 null");
  assert.ok(s.sockets.length > 70 && s.sockets.length < 170, String(s.sockets.length));
});

test("a silent connection is left, then taken up again", () => {
  const s = start();
  s.opened();
  mock.timers.tick(PING_MS);
  assert.equal(s.last().sent.at(-1), "ping");
  s.last().frame(DATA);
  mock.timers.tick(PONG_MS);
  assert.equal(s.link.live, true);
  mock.timers.tick(PING_MS + PONG_MS);
  assert.equal(s.sockets[0].closedWith, 4001);
  assert.ok(s.log.includes("away"));
  attempt(s);
});

test("the user leaves, connected or not", () => {
  const s = start();
  s.opened();
  s.link.close();
  assert.equal(s.last().sent.at(-1), "close1");
  assert.equal(s.link.live, false);
  s.last().end(1006);
  assert.equal(s.log.at(-1), "end 1 null");

  const away = start();
  away.opened();
  away.last().end(1006);
  away.link.close();
  assert.equal(away.log.at(-1), "end 1 null");
  mock.timers.tick(GIVE_UP_MS);
  assert.equal(away.sockets.length, 1);
});
