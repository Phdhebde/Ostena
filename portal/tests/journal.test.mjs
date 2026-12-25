// The reader of the journal of a web application session (ADR-0030): the
// requests in order, the end of the session, the bound of the display, and
// lines it cannot read counted, never shown.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readJournal } from "../src/journal.ts";

const line = (o) => JSON.stringify({ v: "web-jsonl-v1", session: "s", ...o }) + "\n";
const request = (path, extra = {}) =>
  line({
    ts_ms: 1796000000123,
    kind: "request",
    origin: "https://bmc.lan.example",
    method: "GET",
    path,
    status: 200,
    bytes_in: 0,
    bytes_out: 5120,
    duration_ms: 4,
    ...extra,
  });
const bytes = (s) => new TextEncoder().encode(s);

test("requests and end are read", () => {
  const j = readJournal(
    bytes(
      request("/login", { kind: "login", method: "POST", status: 302 }) +
        request("/ui") +
        request("/admin", { kind: "denied", status: 403, code: "WPX-E012" }) +
        line({ ts_ms: 2, kind: "end", reason: "closed" }),
    ),
  );
  assert.equal(j.requests.length, 3);
  assert.equal(j.requests[0].kind, "login");
  assert.equal(j.requests[1].path, "/ui");
  assert.equal(j.requests[1].bytesOut, 5120);
  assert.equal(j.requests[2].code, "WPX-E012");
  assert.equal(j.requests[2].scopeCode, null);
  assert.equal(j.end, "closed");
  assert.equal(j.unreadable, 0);
});

test("files are read with the requests", () => {
  const file = { kind: "file", origin: "", method: "DOWNLOAD", sha256: "00" };
  const j = readJournal(bytes(request("rapport.txt", file)));
  assert.deepEqual([j.requests[0].kind, j.requests[0].path, j.unreadable], ["file", "rapport.txt", 0]);
});

test("a cut journal has no end, unreadable lines are counted", () => {
  const j = readJournal(bytes(request("/a") + "{oops\n" + line({ kind: "other" }) + '{"v":"web-jsonl-v1","ki'));
  assert.equal(j.requests.length, 1);
  assert.equal(j.end, null);
  assert.equal(j.unreadable, 3);
});

test("the display is bounded", () => {
  const j = readJournal(bytes(request("/a") + request("/b") + request("/c")), 2);
  assert.equal(j.requests.length, 2);
  assert.equal(j.dropped, 1);
});

test("odd values are neutralised", () => {
  const j = readJournal(bytes(request("<script>", { status: -1, bytes_out: "9", code: 5 })));
  assert.equal(j.requests[0].path, "<script>");
  assert.equal(j.requests[0].status, 0);
  assert.equal(j.requests[0].bytesOut, 0);
  assert.equal(j.requests[0].code, null);
});
