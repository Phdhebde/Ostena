// The journal of a web application session (`web-jsonl-v1`, ADR-0030),
// read for the portal: one JSON object per line, the last one naming the
// end of the session. The core checked every line before sealing it; the
// portal still reads defensively and never renders anything as HTML.

/** One request of the journal, or one file of an isolated browser: its
 *  way as `method` (`UPLOAD`, `DOWNLOAD`, `PRINT`), its name as `path`. */
export interface JournalRequest {
  tsMs: number;
  kind: "request" | "denied" | "login" | "ws_open" | "ws_close" | "file";
  origin: string;
  method: string;
  path: string;
  status: number;
  bytesIn: number;
  bytesOut: number;
  durationMs: number;
  code: string | null;
  scopeCode: string | null;
}

/** A journal read. */
export interface Journal {
  requests: JournalRequest[];
  /** The end of the session, `null` for a journal cut before its end. */
  end: string | null;
  /** Requests beyond the display bound, not kept. */
  dropped: number;
  /** Lines that could not be read. */
  unreadable: number;
}

/** Most requests kept for display. */
export const MAX_SHOWN = 5000;

const KINDS = new Set(["request", "denied", "login", "ws_open", "ws_close", "file"]);

const text = (v: unknown): string => (typeof v === "string" ? v : "");
const count = (v: unknown): number => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : 0);

/** Reads the bytes of a journal. */
export function readJournal(bytes: Uint8Array, max = MAX_SHOWN): Journal {
  const journal: Journal = { requests: [], end: null, dropped: 0, unreadable: 0 };
  const lines = new TextDecoder("utf-8", { fatal: false }).decode(bytes).split("\n");
  for (const line of lines) {
    if (line === "") {
      continue;
    }
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      journal.unreadable += 1;
      continue;
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      journal.unreadable += 1;
      continue;
    }
    const o = value as Record<string, unknown>;
    if (o.v !== "web-jsonl-v1") {
      journal.unreadable += 1;
      continue;
    }
    if (o.kind === "end") {
      journal.end = text(o.reason);
      continue;
    }
    if (typeof o.kind !== "string" || !KINDS.has(o.kind)) {
      journal.unreadable += 1;
      continue;
    }
    if (journal.requests.length >= max) {
      journal.dropped += 1;
      continue;
    }
    journal.requests.push({
      tsMs: count(o.ts_ms),
      kind: o.kind as JournalRequest["kind"],
      origin: text(o.origin),
      method: text(o.method),
      path: text(o.path),
      status: count(o.status),
      bytesIn: count(o.bytes_in),
      bytesOut: count(o.bytes_out),
      durationMs: count(o.duration_ms),
      code: typeof o.code === "string" ? o.code : null,
      scopeCode: typeof o.scope_code === "string" ? o.scope_code : null,
    });
  }
  return journal;
}
