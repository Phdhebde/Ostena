// What the pages of the vault compute (ADR-0038, section 13): apart from
// them, so that it is tested without a browser.
import type { CheckoutItem, VaultAccount } from "./api";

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
  if (s.status !== "ready") {
    return s.status;
  }
  if (s.failures > 0) {
    return "failing";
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

const ORDER: readonly Standing[] = ["incident", "altered", "absent", "failing", "rotating", "seen", "unknown", "ready"];

/** Those that need someone first, then as the core lists them. */
export function byNeed(accounts: readonly VaultAccount[]): VaultAccount[] {
  return [...accounts].sort((a, b) => ORDER.indexOf(standingOf(a)) - ORDER.indexOf(standingOf(b)));
}

/** How many need someone. */
export function toHandle(accounts: readonly VaultAccount[]): number {
  return accounts.filter((a) => TONES[standingOf(a)] === "bad").length;
}
