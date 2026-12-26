// The words of the journal (ADR-0055): how its entries, their values and
// its filters read, in the language of the page.
import type { JournalEntry, JournalFacet, JournalField, JournalFilter } from "./api";
import { onServer, readingOf, secondsOf } from "./audit-log";
import { formatDuration, formatWhen, hasText, lang, refusalMessage, t } from "./i18n.svelte";
import type { Key } from "./i18n.svelte";

const or = (key: string, otherwise: string) => (hasText(key) ? t(key as Key) : otherwise);

export const titleOf = (event: string): string => or(`event.${event}`, event);

export function actorOf({ actor }: JournalEntry): string {
  const { kind, name, id } = actor;
  if (kind === "core") {
    return "Ostena";
  }
  if (kind === "agent") {
    return t("journal.gateway", { name: name ?? id ?? "" });
  }
  return name === undefined ? (id ?? t("journal.erased")) : someone(name);
}

/** Someone by the name that the chain gives. */
function someone(name: string): string {
  const account = onServer(name);
  return account === undefined ? name : t("journal.server", { name: account });
}

export const labelOf = (field: JournalField): string => or(`field.${field.name}`, field.name);

export function valueOf(field: JournalField): string {
  const { name, value } = field;
  if (value === undefined) {
    return t("journal.erased");
  }
  switch (readingOf(field)) {
    case "time":
      return formatWhen(secondsOf(value));
    case "duration":
      return formatDuration(Number(value));
    case "yesno":
      return t(value === "true" ? "journal.yes" : "journal.no");
    case "code":
      return hasText(`refusal.${value}`) ? `${refusalMessage(value)} (${value})` : value;
    case "word": {
      const family = name.replace(/s$/, "");
      return value
        .split(/[ ,]+/)
        .map((word) => or(`${family}.${word}`, word))
        .join(", ");
    }
    case "text":
      return value;
  }
}

/** The value of a filter or of a facet. */
export function nameOf(on: JournalFacet, { value, label }: Pick<JournalFilter, "value"> & { label?: string }): string {
  switch (on) {
    case "topic":
      return or(`journal.topic.${value}`, value);
    case "event":
      return titleOf(value);
    case "outcome":
      return or(`journal.outcome.${value}`, value);
    case "actor":
      return value === "core" ? "Ostena" : someone(label ?? value);
    case "target":
    case "source":
      return value;
  }
}

/** The time of an entry, to the second. */
export const clockOf = (unix: number): string =>
  new Intl.DateTimeFormat(lang() === "fr" ? "fr-FR" : "en-GB", { timeStyle: "medium" }).format(new Date(unix * 1000));

export const numberOf = (count: number): string => new Intl.NumberFormat(lang() === "fr" ? "fr-FR" : "en-GB").format(count);
