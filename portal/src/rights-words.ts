// The words of a right (ADR-0052, section 5), the same on every page.
import { formatDate, t } from "./i18n.svelte";
import type { Key } from "./i18n.svelte";
import type { RightItem, ScheduleItem } from "./api";
import { NO_END, following, protocolsOf, rangeOf } from "./rights";
import type { Range } from "./rights";

/** `08:00` as people say it, `24:00` as midnight. */
const hour = (text: string) => {
  const [h = "", m = ""] = text.split(":");
  return t(m === "00" ? "hours.round" : "hours.time", { hour: Number(h), minutes: m });
};

export function rangeWords(r: Range): string {
  const name = (d: string | undefined) => t(`hours.${d ?? "mon"}` as Key);
  const days =
    r.days.length === 7
      ? t("hours.everyDay")
      : following(r.days)
        ? t("hours.days", { first: name(r.days[0]), last: name(r.days.at(-1)) })
        : r.days.map(name).join(", ");
  return t("hours.range", { days, from: hour(r.from), to: hour(r.to) });
}

/** The hours of a window, in words; its name when it is not known here. */
export function hoursOf(name: string, schedules: readonly ScheduleItem[]): string {
  const ranges = schedules.find((s) => s.name === name)?.slots.map(rangeOf);
  if (ranges === undefined || ranges.length > 2 || ranges.includes(null)) {
    return name;
  }
  return ranges.map((r) => rangeWords(r as Range)).join(" ; ");
}

/** When a right ends. */
export const endOf = (until: number | undefined): string =>
  until === undefined || until >= NO_END ? t("rights.endless") : t("people.until", { when: formatDate(until) });

export const wayOf = (way: string): string => {
  const words = protocolsOf(way).map((p) => t(`way.${p}` as Key));
  const last = words.pop() ?? "";
  return words.length === 0 ? last : t("rights.and", { first: words.join(", "), last });
};

export const placeOf = (r: RightItem): string => r.target.display_name ?? r.target.name;

/** The account and the way in. */
export function accountOf(r: RightItem): string {
  const way = wayOf(r.protocols.join("+"));
  return r.target.kind === "group" ? t("rights.everyAccount", { way }) : `${r.target.account ?? ""}, ${way}`;
}
