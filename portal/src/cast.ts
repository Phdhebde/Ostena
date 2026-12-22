// The reader of the SSH transcripts (ADR-0016): asciicast v2, as the core
// writes it. The file is read line by line, as its bytes come, so that the
// player never holds more than one line besides what it has not yet
// played: a transcript of several gigabytes is read in bounded memory.
//
// The reader is strict on the header (a file it cannot place is refused,
// `REC-E001`) and lenient on the events: a line it cannot read is counted
// and skipped, as a player would skip a frame it cannot draw. Nothing read
// here is trusted: the text of the session goes to an isolated terminal
// (xterm.js, no input, no host features), never into the page.

/** Longest line read, bytes: an output event of the core is at most a few
 *  tens of KiB once escaped; past this, the line is skipped. */
export const MAX_LINE = 1 << 20;

/** The header of a transcript. */
export interface CastHeader {
  /** Columns and rows of the terminal at the start. */
  width: number;
  height: number;
  /** Start of the session, Unix seconds (agent clock), if given. */
  timestamp: number | null;
  /** The command of an `exec`, if any. */
  command: string | null;
  /** The `TERM` of the session, if it had a terminal. */
  term: string | null;
}

/** An event of a transcript; `at` in ms from the start. */
export type CastEvent =
  | { at: number; kind: "output"; data: string }
  | { at: number; kind: "resize"; cols: number; rows: number }
  | { at: number; kind: "marker"; label: string };

/** Code of a header the reader refuses (as the reader of the core). */
export const BAD_HEADER = "REC-E001";

const SIZE = /^([1-9][0-9]{0,3})x([1-9][0-9]{0,3})$/;

function dimension(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 9999
    ? value
    : null;
}

function text(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/** Reads the header line; throws `BAD_HEADER` if it is not asciicast v2. */
export function readHeader(line: string): CastHeader {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    throw BAD_HEADER;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw BAD_HEADER;
  }
  const o = value as Record<string, unknown>;
  const width = dimension(o["width"]);
  const height = dimension(o["height"]);
  if (o["version"] !== 2 || width === null || height === null) {
    throw BAD_HEADER;
  }
  const env = o["env"];
  const term =
    typeof env === "object" && env !== null && !Array.isArray(env)
      ? text((env as Record<string, unknown>)["TERM"])
      : null;
  const timestamp = o["timestamp"];
  return {
    width,
    height,
    timestamp: typeof timestamp === "number" && Number.isFinite(timestamp) ? timestamp : null,
    command: text(o["command"]),
    term,
  };
}

/** Reads one event line; `null` for a line it cannot read. Unknown kinds
 *  (an input event, which the core never writes) are skipped as well. */
export function readEvent(line: string): CastEvent | null {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  if (!Array.isArray(value) || value.length !== 3) {
    return null;
  }
  const [t, kind, data] = value as [unknown, unknown, unknown];
  if (typeof t !== "number" || !Number.isFinite(t) || t < 0 || typeof data !== "string") {
    return null;
  }
  const at = t * 1000;
  if (kind === "o") {
    return { at, kind: "output", data };
  }
  if (kind === "r") {
    const size = SIZE.exec(data);
    return size === null ? null : { at, kind: "resize", cols: Number(size[1]), rows: Number(size[2]) };
  }
  if (kind === "m") {
    return { at, kind: "marker", label: data };
  }
  return null;
}

/** Splits bytes into lines and reads them, chunk after chunk. */
export class CastReader {
  private readonly decoder = new TextDecoder("utf-8");
  /** Bytes of the line being read. */
  private parts: Uint8Array[] = [];
  private partLength = 0;
  /** The line being read is past `MAX_LINE`: skipped to its end. */
  private skipping = false;
  /** Time of the last event: events never go back in time. */
  private last = 0;
  header: CastHeader | null = null;
  /** Lines skipped: unreadable, too long, or of an unknown kind. */
  unreadable = 0;

  /** Reads `bytes`; `end` once the file is over (a last line without its
   *  line feed is then read). Throws `BAD_HEADER` for a bad header. */
  push(bytes: Uint8Array, end = false): CastEvent[] {
    const events: CastEvent[] = [];
    let start = 0;
    for (;;) {
      const newline = bytes.indexOf(0x0a, start);
      if (newline < 0) {
        this.keep(bytes.subarray(start));
        break;
      }
      this.keep(bytes.subarray(start, newline));
      this.line(events);
      start = newline + 1;
    }
    if (end && (this.partLength > 0 || this.skipping)) {
      this.line(events);
    }
    return events;
  }

  private keep(bytes: Uint8Array): void {
    if (this.skipping || bytes.length === 0) {
      return;
    }
    if (this.partLength + bytes.length > MAX_LINE) {
      this.parts = [];
      this.partLength = 0;
      this.skipping = true;
      return;
    }
    // A copy: the chunk may be a view on a buffer the caller reuses.
    this.parts.push(bytes.slice());
    this.partLength += bytes.length;
  }

  private line(events: CastEvent[]): void {
    const skipped = this.skipping;
    const parts = this.parts;
    this.parts = [];
    this.partLength = 0;
    this.skipping = false;
    if (skipped) {
      if (this.header === null) {
        throw BAD_HEADER;
      }
      this.unreadable += 1;
      return;
    }
    let bytes: Uint8Array;
    if (parts.length === 1 && parts[0] !== undefined) {
      bytes = parts[0];
    } else {
      bytes = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
      let at = 0;
      for (const p of parts) {
        bytes.set(p, at);
        at += p.length;
      }
    }
    const line = this.decoder.decode(bytes).replace(/\r$/, "");
    if (this.header === null) {
      this.header = readHeader(line);
      return;
    }
    if (line.trim() === "") {
      return;
    }
    const event = readEvent(line);
    if (event === null) {
      this.unreadable += 1;
      return;
    }
    event.at = Math.max(event.at, this.last);
    this.last = event.at;
    events.push(event);
  }
}
