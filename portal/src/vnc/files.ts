// The files of an application in the isolated browser (ADR-0013), between
// this page and the agent: what the application asks for, chosen by the
// user, and what it gives, saved by the browser of the user. Only what the
// right allows passes: the agent decides, and journals each file with its
// digest. Both ends check it.

/** What the files need from the protocol core (Client). */
export interface FilesClient {
  lastTransfer(): number;
  lastCode(): number;
  takeData(): Uint8Array;
  isSendingFiles(): boolean;
  answerFiles(request: number, count: number): void;
  offerFile(transfer: number, size: bigint, name: string): void;
  fileBytes(transfer: number, offset: bigint, data: Uint8Array): void;
  endFile(transfer: number, digest: Uint8Array): void;
  cancelFile(transfer: number, reason: number): void;
}

/** The frame types of files. */
export interface FileTypes {
  request: number;
  offer: number;
  chunk: number;
  end: number;
  cancel: number;
}

export interface FilesEvents {
  /** Queues frames and sends them; nothing once the session is over. */
  queue: (action: () => void) => void;
  ended: () => boolean;
  /** The application asks for files, or for one. */
  asked: (multiple: boolean) => void;
  /** The file under way, null when there is none any more. */
  passing: (passing: { name: string; sending: boolean } | null) => void;
  /** A file has come whole. */
  save: (name: string, file: Blob) => void;
}

/** Bytes queued at once. */
const PIECE = 512 * 1024;
/** Between two looks at what leaves. */
const LOOK_MS = 10;
/** No agent takes a larger file (256 MiB): only its size leaves, for the
 *  agent to refuse it, and say so. */
const LARGEST = 256 * 1024 * 1024;
/** Reason of a cancelled transfer that failed. */
const FAILED = 3;

const digestOf = async (bytes: Uint8Array) =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));

/** The bytes of a file received, joined. */
function join(parts: readonly Uint8Array[]): Uint8Array {
  const all = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.length;
  }
  return all;
}

export class SessionFiles {
  private readonly client: FilesClient;
  private readonly types: FileTypes;
  private readonly events: FilesEvents;
  private request: number | null = null;
  private arriving: { transfer: number; name: string; parts: Uint8Array[] } | null = null;
  /** Number of the last file sent: never one of the agent, which counts
   *  from 1. */
  private last = 0x8000_0000;
  /** The deposit under way: another one, or a refusal, ends it. */
  private deposit = 0;

  constructor(client: FilesClient, types: FileTypes, events: FilesEvents) {
    this.client = client;
    this.types = types;
    this.events = events;
  }

  /** Takes a frame received; `false` if it is not one of files. */
  frame(type: number): boolean {
    switch (type) {
      case this.types.request:
        this.request = this.client.lastTransfer();
        this.events.asked(this.client.lastCode() === 1);
        return true;
      case this.types.offer: {
        const name = new TextDecoder().decode(this.client.takeData());
        this.arriving = { transfer: this.client.lastTransfer(), name, parts: [] };
        this.events.passing({ name, sending: false });
        return true;
      }
      case this.types.chunk:
        this.arriving?.parts.push(this.client.takeData());
        return true;
      case this.types.end:
        void this.arrived(this.client.takeData());
        return true;
      case this.types.cancel:
        // One sent that the agent refuses, or one received that stops.
        if (this.client.lastTransfer() === this.last) {
          this.deposit += 1;
          this.events.passing(null);
        } else if (this.arriving?.transfer === this.client.lastTransfer()) {
          this.arriving = null;
          this.events.passing(null);
        }
        return true;
      default:
        return false;
    }
  }

  private async arrived(digest: Uint8Array) {
    const file = this.arriving;
    this.arriving = null;
    if (file === null) {
      return;
    }
    const bytes = join(file.parts);
    const same = (await digestOf(bytes)).every((byte, i) => byte === digest[i]);
    this.events.passing(null);
    if (same) {
      this.events.save(file.name, new Blob([bytes as Uint8Array<ArrayBuffer>], { type: "application/octet-stream" }));
    }
  }

  /** Answers the application with these files, none to refuse. */
  async give(files: readonly File[]): Promise<void> {
    const { client, events, request } = this;
    if (request === null) {
      return;
    }
    this.request = null;
    this.deposit += 1;
    const deposit = this.deposit;
    const over = () => events.ended() || this.deposit !== deposit;
    events.queue(() => client.answerFiles(request, files.length));
    for (const file of files) {
      this.last += 1;
      const transfer = this.last;
      events.passing({ name: file.name, sending: true });
      events.queue(() => client.offerFile(transfer, BigInt(file.size), file.name));
      if (file.size > LARGEST) {
        break;
      }
      let bytes: Uint8Array;
      try {
        bytes = new Uint8Array(await file.arrayBuffer());
      } catch {
        // Gone, or not readable any more.
        if (!over()) {
          events.queue(() => client.cancelFile(transfer, FAILED));
        }
        break;
      }
      const digest = await digestOf(bytes);
      for (let at = 0; at < bytes.length && !over(); at += PIECE) {
        const piece = bytes.subarray(at, at + PIECE);
        events.queue(() => client.fileBytes(transfer, BigInt(at), piece));
        while (!events.ended() && client.isSendingFiles()) {
          await new Promise((resolve) => setTimeout(resolve, LOOK_MS));
        }
      }
      if (over()) {
        break;
      }
      events.queue(() => client.endFile(transfer, digest));
    }
    if (this.deposit === deposit) {
      events.passing(null);
    }
  }
}

/** Saves a file with the browser of the user. */
export function saveFile(name: string, file: Blob) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(file);
  link.download = name;
  link.click();
  // The browser reads it after this turn.
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
}
