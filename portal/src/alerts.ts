// What the pages of the alerts compute (ADR-0066): apart from them, so that
// it is tested without a browser.
import type { AlertChange, AlertDestination, AlertKind, AlertLanguage, AlertTopic } from "./api";

export const KINDS: readonly AlertKind[] = ["email", "teams", "webhook"];
export const TOPICS: readonly AlertTopic[] = ["requests", "emergencies", "gateways", "expiring", "accounts", "health"];

/** A destination being typed. */
export interface Draft {
  kind: AlertKind;
  name: string;
  topics: AlertTopic[];
  withNames: boolean;
  language: AlertLanguage;
  classicTls: boolean;
  enabled: boolean;
  /** Empty, for an address that is kept and never shown. */
  address: string;
  /** Empty, for a secret that is kept. */
  secret: string;
  /** Whether what a webhook receives is signed. */
  signed: boolean;
  own: boolean;
  authority: string;
  security: "tls" | "starttls";
  sender: string;
  recipients: string;
  login: string;
}

/** `d` to change, or a new destination in the language of the page. */
export function draftOf(d: AlertDestination | null, language: AlertLanguage): Draft {
  const s = d?.settings;
  return {
    kind: d?.kind ?? "email",
    name: s?.name ?? "",
    topics: [...(s?.topics ?? TOPICS)],
    withNames: s?.with_names ?? false,
    language: s?.language ?? language,
    classicTls: s?.classic_tls ?? false,
    enabled: s?.enabled ?? true,
    address: d?.kind === "email" ? d.server : "",
    secret: "",
    signed: d?.has_secret ?? false,
    own: d?.has_authority ?? false,
    authority: "",
    security: s?.mail?.security ?? "starttls",
    sender: s?.mail?.sender ?? "",
    recipients: (s?.mail?.recipients ?? []).join("\n"),
    login: s?.mail?.login ?? "",
  };
}

/** What to send: what is kept is left out, `old` being what is there. */
export function changeOf(draft: Draft, old: AlertDestination | null): AlertChange {
  const mail = draft.kind === "email";
  const login = draft.login.trim();
  const address = draft.address.trim();
  const change: AlertChange = {
    settings: {
      name: draft.name.trim(),
      topics: TOPICS.filter((topic) => draft.topics.includes(topic)),
      with_names: draft.withNames,
      language: draft.language,
      classic_tls: draft.classicTls,
      enabled: draft.enabled,
    },
  };
  if (mail) {
    change.settings.mail = {
      security: draft.security,
      sender: draft.sender.trim(),
      recipients: draft.recipients.split(/[\s,;]+/).filter((r) => r !== ""),
      ...(login === "" ? {} : { login }),
    };
  }
  if (address !== "" && !(mail && address === old?.server)) {
    change.address = address;
  }
  if (draft.secret !== "" && (mail ? login !== "" : draft.signed)) {
    change.secret = draft.secret;
  } else if (draft.kind === "webhook" && old?.has_secret === true && !draft.signed) {
    change.secret = "";
  }
  if (draft.own && draft.authority.trim() !== "") {
    change.authority = draft.authority;
  } else if (!draft.own && old?.has_authority === true) {
    change.authority = "";
  }
  return change;
}

/** Whether the password must be typed again: it was given for a server, and
 *  does not go to another one. */
export function secretAgain(draft: Draft, old: AlertDestination | null): boolean {
  if (draft.kind !== "email" || draft.login.trim() === "") {
    return false;
  }
  const change = changeOf({ ...draft, secret: "" }, old);
  return old?.has_secret !== true || change.address !== undefined || change.authority !== undefined;
}

/** A key of 32 random bytes, as the core reads it. */
export const newKey = (): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");

const REASONS = ["ALR-E001", "ALR-E002", "ALR-E003", "ALR-E004", "ALR-E005", "ALR-E006"] as const;
export type Reason = (typeof REASONS)[number];

/** Why a message did not leave: its code, and the answer of the server. */
export function reasonOf(error: string): { code: Reason; answer: string } {
  const code = REASONS.find((c) => error.startsWith(`[${c}]`)) ?? "ALR-E001";
  return { code, answer: /\((?:HTTP|SMTP) \d{3}\)$/.exec(error)?.[0].slice(1, -1) ?? "" };
}

export type State = "off" | "failing" | "working" | "ready";
export const stateOf = (d: AlertDestination): State =>
  !d.settings.enabled ? "off" : d.failing_since !== undefined ? "failing" : d.sent_at !== undefined ? "working" : "ready";
