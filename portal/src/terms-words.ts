// The terms of an access in words, line by line (ADR-0056, section 8): what
// the page shows of a line that is closed, and what tells that it changed.
import type { Protocol } from "./api";
import { formatDate, formatDuration, t } from "./i18n.svelte";
import type { Key } from "./i18n.svelte";
import { PROTOCOLS, dateField, levelOf, meaningful } from "./rights";
import { hoursOf, rangeWords } from "./rights-words";
import { OTHER_NETWORK } from "./terms.svelte";
import type { Terms } from "./terms.svelte";

/** The lines, those of every day first. */
export const LINES = ["effect", "when", "until", "during", "where", "longest", "ways"] as const;
export type Line = (typeof LINES)[number];

export interface Told {
  words: string;
  /** The same for the same terms, whatever the words. */
  key: string;
}
export type Snapshot = Readonly<Record<Line, Told>>;

/** Some words are written for the middle of a sentence. */
export const capital = (words: string): string => words.charAt(0).toUpperCase() + words.slice(1);

/** Lines that say something: a rule that forbids has no hours, no place and
 *  allows nothing. */
export const spoken = (terms: Terms): readonly Line[] => (terms.allow ? LINES : ["effect", "until", "ways"]);

export function snapshotOf(terms: Terms, offered: readonly Protocol[]): Snapshot {
  const unfinished = terms.unfinished;
  const told = (line: Line, words: () => string, key: string): Told => ({
    words: unfinished.includes(line) ? t("terms.toComplete") : words(),
    key,
  });
  const protocols = terms.protocolsOf(offered);
  const held = meaningful(terms.functions, protocols);
  const level = levelOf(held, protocols);
  const end = terms.end();
  const network = terms.network === OTHER_NETWORK ? terms.networkName : terms.network;
  const own = terms.own;
  return {
    effect: told("effect", () => t(terms.allow ? "terms.allowed" : "terms.denied"), String(terms.allow)),
    when: told(
      "when",
      () =>
        terms.onRequest
          ? t("rights.onRequest")
          : terms.when === ""
            ? t("terms.anytime")
            : terms.when === "other"
              ? capital(rangeWords(own.range))
              : capital(hoursOf(terms.when, terms.schedules)),
      terms.onRequest ? "?" : terms.when === "other" ? own.name : terms.when,
    ),
    until: told("until", () => (end === undefined ? t("rights.endless") : formatDate(end)), end === undefined ? "" : terms.until === "date" ? terms.date : dateField(end)),
    during: told(
      "during",
      () => (level === undefined ? capital(held.map((f) => t(`function.${f}` as Key)).join(", ")) : t(`terms.level.${level}`)),
      [...held].sort().join(),
    ),
    where: told("where", () => (network === "" ? t("terms.anywhere") : network), `${terms.network} ${terms.network === OTHER_NETWORK ? network : ""}`),
    longest: told("longest", () => formatDuration(terms.longest), String(terms.longest)),
    ways: told("ways", () => capital(protocols.map((p) => t(`way.${p}` as Key)).join(", ")), PROTOCOLS.filter((p) => protocols.includes(p)).join()),
  };
}

/** The lines that differ, for what the terms are now. */
export const changedLines = (before: Snapshot, now: Snapshot, terms: Terms): Line[] =>
  spoken(terms).filter((line) => before[line].key !== now[line].key);

