// The reader and player of the SSH transcripts (ADR-0016): asciicast v2
// read line by line as its bytes come, whatever the cuts; a bad header
// refused; unreadable lines counted; events written at their time, the
// player asking for the next chunk only as it plays.
import { test } from "node:test";
import assert from "node:assert/strict";
import { CastReader, MAX_LINE, readEvent, readHeader } from "../src/cast.ts";
import { CastPlayer, bytesFeed, liveFeed } from "../src/cast-player.ts";

const header = JSON.stringify({
  version: 2,
  width: 100,
  height: 30,
  timestamp: 1796000000,
  title: "ostena s",
  env: { TERM: "xterm-256color" },
});
const cast = [
  header,
  '[0.000000, "o", "\\u001b[1mbonjour\\u001b[0m\\r\\n"]',
  '[0.250000, "r", "120x40"]',
  '[0.500000, "o", "été ✓\\r\\n"]',
  '[0.750000, "m", "file-read /etc/hosts"]',
  '[1.000000, "m", "exit-status 0"]',
].join("\n") + "\n";
const bytes = (s) => new TextEncoder().encode(s);

test("header and events are read", () => {
  const reader = new CastReader();
  const events = reader.push(bytes(cast), true);
  assert.deepEqual(reader.header, {
    width: 100,
    height: 30,
    timestamp: 1796000000,
    command: null,
    term: "xterm-256color",
  });
  assert.deepEqual(events, [
    { at: 0, kind: "output", data: "\u001b[1mbonjour\u001b[0m\r\n" },
    { at: 250, kind: "resize", cols: 120, rows: 40 },
    { at: 500, kind: "output", data: "été ✓\r\n" },
    { at: 750, kind: "marker", label: "file-read /etc/hosts" },
    { at: 1000, kind: "marker", label: "exit-status 0" },
  ]);
  assert.equal(reader.unreadable, 0);
});

test("any cut of the bytes gives the same events", () => {
  const whole = new CastReader().push(bytes(cast), true);
  const all = bytes(cast);
  // Every cut in two, and cuts of every size (UTF-8 sequences split too).
  for (let cut = 0; cut <= all.length; cut += 1) {
    const r = new CastReader();
    const events = [...r.push(all.subarray(0, cut)), ...r.push(all.subarray(cut), true)];
    assert.deepEqual(events, whole, `cut at ${cut}`);
  }
  for (const size of [1, 2, 3, 7, 64]) {
    const r = new CastReader();
    const events = [];
    for (let at = 0; at < all.length; at += size) {
      events.push(...r.push(all.subarray(at, at + size)));
    }
    events.push(...r.push(new Uint8Array(0), true));
    assert.deepEqual(events, whole, `chunks of ${size}`);
  }
});

test("a last line without its line feed is read at the end", () => {
  const r = new CastReader();
  const events = r.push(bytes(`${header}\n[1.5, "o", "x"]`));
  assert.equal(events.length, 0);
  assert.deepEqual(r.push(new Uint8Array(0), true), [{ at: 1500, kind: "output", data: "x" }]);
});

test("a bad header is refused", () => {
  for (const bad of [
    "",
    "not json",
    "[]",
    '{"version": 1, "width": 80, "height": 24}',
    '{"version": 2, "width": 0, "height": 24}',
    '{"version": 2, "width": 80.5, "height": 24}',
    '{"version": 2, "width": 80}',
  ]) {
    assert.throws(() => readHeader(bad), (e) => e === "REC-E001", bad);
    assert.throws(() => new CastReader().push(bytes(`${bad}\n`)), (e) => e === "REC-E001", bad);
  }
  assert.throws(
    () => new CastReader().push(new Uint8Array(MAX_LINE + 1).fill(0x20), true),
    (e) => e === "REC-E001",
  );
});

test("unreadable lines are counted and skipped", () => {
  const r = new CastReader();
  const long = `[1, "o", "${"a".repeat(MAX_LINE)}"]`;
  const events = r.push(
    bytes(
      [
        header,
        "garbage",
        '[1, "i", "typed"]',
        '[1, "r", "0x10"]',
        '[-1, "o", "x"]',
        '[1, "o"]',
        long,
        "",
        '[2, "o", "ok"]',
      ].join("\n"),
    ),
    true,
  );
  assert.deepEqual(events, [{ at: 2000, kind: "output", data: "ok" }]);
  assert.equal(r.unreadable, 6);
});

test("events never go back in time", () => {
  const r = new CastReader();
  const events = r.push(bytes(`${header}\n[2, "o", "a"]\n[1, "o", "b"]\n`), true);
  assert.deepEqual(
    events.map((e) => e.at),
    [2000, 2000],
  );
  assert.equal(readEvent('[1e400, "o", "x"]'), null);
});

/** A clock and animation frames run by hand. */
function manual() {
  let now = 0;
  const frames = new Map();
  let next = 1;
  return {
    clock: {
      now: () => now,
      schedule: (callback) => {
        frames.set(next, callback);
        return next++;
      },
      cancel: (handle) => frames.delete(handle),
    },
    async advance(ms) {
      now += ms;
      const due = [...frames.entries()];
      frames.clear();
      for (const [, callback] of due) {
        callback();
      }
      // The feed answers in a microtask.
      await new Promise((resolve) => setImmediate(resolve));
    },
  };
}

function screen() {
  const calls = [];
  return {
    calls,
    write: (data) => calls.push(["write", data]),
    resize: (cols, rows) => calls.push(["resize", cols, rows]),
    reset: () => calls.push(["reset"]),
  };
}

test("the player writes the events at their time, and ends", async () => {
  const time = manual();
  const s = screen();
  const markers = [];
  let ending = null;
  const player = await CastPlayer.start(s, () => bytesFeed(bytes(cast), 16), true, time.clock);
  player.onMarker = (m) => markers.push(m);
  player.onEnd = (e) => {
    ending = e;
  };
  assert.deepEqual(s.calls, [["reset"], ["resize", 100, 30]]);
  player.play();
  for (let i = 0; i < 20 && ending === null; i += 1) {
    await time.advance(100);
  }
  assert.deepEqual(ending, { complete: true, error: undefined });
  assert.deepEqual(s.calls.slice(2), [
    ["write", "\u001b[1mbonjour\u001b[0m\r\n"],
    ["resize", 120, 40],
    ["write", "été ✓\r\n"],
  ]);
  assert.deepEqual(markers, [
    { at: 750, label: "file-read /etc/hosts" },
    { at: 1000, label: "exit-status 0" },
  ]);
  assert.equal(player.playing, false);
});

test("an incomplete transcript ends with REC-E005, and restarts", async () => {
  const time = manual();
  const s = screen();
  let ending = null;
  let opened = 0;
  const player = await CastPlayer.start(
    s,
    () => {
      opened += 1;
      return bytesFeed(bytes(cast));
    },
    false,
    time.clock,
  );
  player.onEnd = (e) => {
    ending = e;
  };
  player.setSpeed(8);
  player.play();
  for (let i = 0; i < 5 && ending === null; i += 1) {
    await time.advance(100);
  }
  assert.deepEqual(ending, { complete: false, error: "REC-E005" });
  player.restart();
  assert.equal(opened, 2);
  assert.deepEqual(s.calls.at(-1), ["reset"]);
  player.close();
});

test("the player reads the feed as it plays, not ahead", async () => {
  const time = manual();
  const lines = [header];
  for (let i = 0; i < 5000; i += 1) {
    lines.push(`[${i}, "o", "line ${i}\\r\\n"]`);
  }
  const all = bytes(lines.join("\n") + "\n");
  let served = 0;
  const feed = () => {
    const inner = bytesFeed(all, 4096);
    return {
      next: async () => {
        const chunk = await inner.next();
        served += chunk?.length ?? 0;
        return chunk;
      },
      close: () => {},
    };
  };
  const player = await CastPlayer.start(screen(), feed, true, time.clock);
  player.play();
  await time.advance(10);
  await time.advance(10);
  // A few chunks read, far from the whole file.
  assert.ok(served < 64 * 1024, `${served} bytes read ahead`);
  player.close();
});

test("a feed that fails stops the replay with its code", async () => {
  const time = manual();
  let calls = 0;
  const feed = () => ({
    next: async () => {
      calls += 1;
      if (calls === 1) {
        return bytes(`${header}\n[0, "o", "a"]\n`);
      }
      throw "WEB-E012";
    },
    close: () => {},
  });
  let ending = null;
  const player = await CastPlayer.start(screen(), feed, true, time.clock);
  player.onEnd = (e) => {
    ending = e;
  };
  player.play();
  for (let i = 0; i < 5 && ending === null; i += 1) {
    await time.advance(100);
  }
  assert.deepEqual(ending, { complete: false, error: "WEB-E012" });
});

test("a feed without header is refused at the start", async () => {
  await assert.rejects(
    CastPlayer.start(screen(), () => bytesFeed(bytes("nope\n")), true, manual().clock),
    (e) => e === "REC-E001",
  );
  await assert.rejects(
    CastPlayer.start(screen(), () => bytesFeed(new Uint8Array(0)), true, manual().clock),
    (e) => e === "REC-E001",
  );
});

test("the window feed asks one window at a time, from the position given", async () => {
  const asked = [];
  const windows = {
    "0.0": { bytes: bytes(`${header}\n[0, "o", "a"]\n`), next: "60.0" },
    "60.0": { bytes: bytes('[1, "o", "b"]\n'), next: null },
  };
  const feed = (await import("../src/cast-player.ts")).windowFeed(async (from) => {
    asked.push(from);
    return windows[from];
  });
  const time = manual();
  const s = screen();
  let ending = null;
  const player = await CastPlayer.start(s, () => feed, true, time.clock);
  assert.deepEqual(asked, ["0.0"]);
  player.onEnd = (e) => {
    ending = e;
  };
  player.play();
  for (let i = 0; i < 30 && ending === null; i += 1) {
    await time.advance(100);
  }
  assert.deepEqual(asked, ["0.0", "60.0"]);
  assert.deepEqual(ending, { complete: true, error: undefined });
  assert.deepEqual(
    s.calls.filter((c) => c[0] === "write").map((c) => c[1]),
    ["a", "b"],
  );
});

test("a refusal of the core while playing ends with its code", async () => {
  const { windowFeed } = await import("../src/cast-player.ts");
  const refusal = Object.assign(new Error("refused"), { code: "WEB-E012" });
  const feed = windowFeed(async (from) => {
    if (from === "0.0") {
      return { bytes: bytes(`${header}\n[0, "o", "a"]\n`), next: "9.0" };
    }
    throw refusal;
  });
  const time = manual();
  let ending = null;
  const player = await CastPlayer.start(screen(), () => feed, true, time.clock);
  player.onEnd = (e) => {
    ending = e;
  };
  player.play();
  for (let i = 0; i < 10 && ending === null; i += 1) {
    await time.advance(100);
  }
  assert.deepEqual(ending, { complete: false, error: "WEB-E012" });
});

test("a session followed live is shown at once, and waits for what comes", async () => {
  const time = manual();
  const s = screen();
  let ending = null;
  let caughtUp = 0;
  const waiting = [];
  const asked = [];
  // The core: a first window, then whatever is given to `answer`.
  const answer = (text, next) => waiting.shift()({ bytes: bytes(text), next });
  const fetchWindow = (from) => {
    asked.push(from);
    return new Promise((resolve) => waiting.push(resolve));
  };
  const starting = CastPlayer.start(
    s,
    () => liveFeed(fetchWindow, () => (caughtUp += 1)),
    true,
    time.clock,
  );
  // Nothing written yet: the empty window stays in the feed.
  answer("", "0.0");
  await time.advance(0);
  answer(`${header}\n[3600.0, "o", "un"]\n`, "0.90");
  const player = await starting;
  player.live = true;
  player.onEnd = (e) => {
    ending = e;
  };
  player.play();
  // An hour into the session, shown in the first frame.
  await time.advance(16);
  assert.deepEqual(s.calls.slice(2), [["write", "un"]]);
  assert.ok(caughtUp > 0);
  answer("", "0.90");
  await time.advance(16);
  assert.equal(ending, null);
  answer('[3601.0, "o", "deux"]\n', null);
  await time.advance(16);
  await time.advance(16);
  await time.advance(16);
  assert.deepEqual(s.calls.slice(3), [["write", "deux"]]);
  assert.deepEqual(ending, { complete: true, error: undefined });
  assert.deepEqual(asked, ["0.0", "0.0", "0.90", "0.90"]);
});

test("a session followed live never outruns the terminal", async () => {
  const time = manual();
  const s = screen();
  s.unwritten = () => 2 << 20;
  const player = await CastPlayer.start(s, () => bytesFeed(bytes(cast)), true, time.clock);
  player.live = true;
  player.play();
  await time.advance(16);
  assert.equal(s.calls.length, 2);
  s.unwritten = () => 0;
  await time.advance(16);
  assert.ok(s.calls.length > 2);
});

test("a replay opened at a moment writes what came before at once, then plays", async () => {
  const time = manual();
  const s = screen();
  const text = `${header}\n[1.0, "o", "un"]\n[3600.0, "o", "deux"]\n[3601.0, "o", "trois"]\n`;
  const player = await CastPlayer.start(s, () => bytesFeed(bytes(text)), true, time.clock);
  const written = () => s.calls.filter((c) => c[0] === "write").map((c) => c[1]).join("");
  let position = 0;
  player.onProgress = (p) => {
    position = p;
  };
  player.skipTo(3599_500);
  player.play();
  for (let i = 0; i < 5; i += 1) {
    await time.advance(16);
  }
  assert.equal(written(), "un");
  assert.ok(position >= 3599_500 && position < 3599_700, String(position));
  // At its own speed from there on.
  await time.advance(500);
  assert.equal(written(), "undeux");
  await time.advance(1000);
  assert.equal(written(), "undeuxtrois");
  // Back to the beginning: nothing is skipped any more.
  player.restart();
  s.calls.length = 0;
  player.play();
  await time.advance(16);
  assert.equal(written(), "");
});

test("the past written at once never outruns the terminal", async () => {
  const time = manual();
  const s = screen();
  s.unwritten = () => 2 << 20;
  const player = await CastPlayer.start(s, () => bytesFeed(bytes(cast)), true, time.clock);
  player.skipTo(60_000);
  player.play();
  await time.advance(16);
  assert.equal(s.calls.length, 2);
  s.unwritten = () => 0;
  await time.advance(16);
  assert.ok(s.calls.length > 2);
});
