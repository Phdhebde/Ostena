// What the pages of the people compute (ADR-0052): apart from them, so that
// it is tested without a browser.
import type { AdminRole } from "./api";

/** The administration roles, in the order of the pages. */
export const ROLES: readonly AdminRole[] = ["admin", "policy", "audit", "supervisor"];

/** What each role lets someone do, in words: the texts `can.*`. */
export const ABILITIES = {
  admin: ["people", "machines", "roles"],
  policy: ["give", "answer", "check"],
  audit: ["journal", "replay"],
  supervisor: ["watch", "cut"],
} as const satisfies Record<AdminRole, readonly string[]>;

/** What the core advises against, and does once told to go on. */
const ADVICE = new Set(["POL-E006", "ADV-E001", "RVW-E005"]);
export const isAdvice = (code: string): boolean => ADVICE.has(code);

/** The login name proposed for a person: the first letter of the first
 *  name, a dot, the last name; what the core takes, or nothing. */
export function loginOf(name: string): string {
  const words = name
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .replace(/[œŒ]/g, "oe")
    .replace(/[æÆ]/g, "ae")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w !== "");
  const last = words.at(-1) ?? "";
  const first = words[0] ?? "";
  return (words.length > 1 ? `${first.charAt(0)}.${last}` : last).slice(0, 64);
}

/** The initials of a person, for the round next to the name. */
export function initialsOf(name: string): string {
  const words = name.split(/\s+/).filter((w) => w !== "");
  return [words[0], words.length > 1 ? words.at(-1) : undefined]
    .map((w) => [...(w ?? "")][0] ?? "")
    .join("")
    .toUpperCase();
}

/** The token of an invitation link, if the address is one; an address cut
 *  by a mail program gives an empty one, which the page refuses. */
export function invitationOf(hash: string): string | null {
  const token = /^#invitation\/(.*)$/.exec(hash)?.[1];
  if (token === undefined) {
    return null;
  }
  return /^[A-Za-z0-9_-]{43}$/.test(token) ? token : "";
}

/** What an application asks to be typed, by groups of four. */
export const spaced = (secret: string): string => (secret.match(/.{1,4}/g) ?? []).join(" ");
