// What the pages of the vault compute (ADR-0038, section 13): apart from
// them, so that it is tested without a browser.
import type { ChangeOutcome, CheckoutItem, VaultAccount } from "./api";

/** How long a password stays on the page, seconds. */
export const DISPLAY_SECS = 60;

/** The requests still open, those that can be used first. */
export function openOnes(items: readonly CheckoutItem[]): CheckoutItem[] {
  return items
    .filter((c) => c.state === "approved" || c.state === "pending")
    .sort((a, b) => Number(b.state === "approved") - Number(a.state === "approved") || a.expires_at - b.expires_at);
}

/** The ended ones, as the core lists them: the last asked first. */
export function endedOnes(items: readonly CheckoutItem[]): CheckoutItem[] {
  return items.filter((c) => c.state !== "approved" && c.state !== "pending");
}

/** What an account of the vault says first. */
export type Standing = "unknown" | "incident" | "altered" | "absent" | "rotating" | "failing" | "seen" | "ready";

export function standingOf(a: VaultAccount): Standing {
  const s = a.state;
  if (s === undefined) {
    return "unknown";
  }
  if (s.status === "incident" || s.status === "altered" || s.status === "absent") {
    return s.status;
  }
  if (s.failures > 0) {
    return "failing";
  }
  if (s.status === "rotating") {
    return "rotating";
  }
  return s.rotates_at === undefined ? "ready" : "seen";
}

export const TONES: Readonly<Record<Standing, "" | "good" | "wait" | "bad">> = {
  unknown: "",
  incident: "bad",
  altered: "bad",
  absent: "bad",
  rotating: "wait",
  failing: "wait",
  seen: "wait",
  ready: "good",
};

/** When the vault changes it next: `soon` once due, `session` for an SSH
 *  certificate, `rule` when the vault alone knows, `hand` when nobody does. */
export type Next = { kind: "at"; when: number } | { kind: "soon" | "session" | "rule" | "hand" } | null;

export function nextOf(a: VaultAccount, now: number): Next {
  const s = a.state;
  if (s === undefined || s.status === "absent" || s.status === "altered" || s.status === "incident") {
    return null;
  }
  if (s.certificate) {
    return { kind: "session" };
  }
  if (s.status === "rotating") {
    return { kind: "soon" };
  }
  if (s.rotates_at === undefined && !s.rotation) {
    return { kind: "hand" };
  }
  const when = s.rotates_at ?? (s.changed_at === undefined || s.every_days === undefined ? undefined : s.changed_at + s.every_days * 86_400);
  if (when === undefined) {
    return { kind: "rule" };
  }
  return when > now ? { kind: "at", when } : { kind: "soon" };
}

/** Whether asking the vault to change it now makes sense. */
export function mayChange(a: VaultAccount): boolean {
  const next = nextOf(a, 0);
  return next !== null && next.kind !== "session" && next.kind !== "hand" && a.state?.status === "ready";
}

/** What became of an order, counted, the changes first. */
export function outcomesOf(results: readonly { outcome: ChangeOutcome }[]): { outcome: ChangeOutcome; count: number }[] {
  return (["ordered", "underway", "no_rotation", "absent", "blocked"] as const)
    .map((outcome) => ({ outcome, count: results.filter((r) => r.outcome === outcome).length }))
    .filter((o) => o.count > 0);
}
