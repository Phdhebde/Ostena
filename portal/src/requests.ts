// The words of the access requests (ADR-0031), shared by their pages.
import type { AccessRequestItem, Protocol } from "./api";
import { DURATION_MAX, DURATION_MIN } from "./api";
import { formatDuration, formatWhen, t } from "./i18n.svelte";
import type { Key } from "./i18n.svelte";

/** The lengths offered: 15 min to 12 h, the bounds of the core. */
export const DURATIONS = [900, 1800, 3600, 7200, 14_400, 28_800, 43_200].filter(
  (d) => d >= DURATION_MIN && d <= DURATION_MAX,
);

/** When the access starts and how long it lasts. */
export function periodOf(r: AccessRequestItem): string {
  if (r.valid_from !== null && r.valid_until !== null) {
    return t("requests.range", { from: formatWhen(r.valid_from), until: formatWhen(r.valid_until) });
  }
  const from = r.starts_at === null ? t("requests.fromApproval") : formatWhen(r.starts_at);
  return t("requests.asked", { from, duration: formatDuration(r.duration_secs) });
}

/** What may be asked beyond the bare access, by protocol: a word of the
 *  page (`function.…`) and the functions it stands for. With RDP, a file
 *  goes through a drive: the core refuses one without the other. */
export const CHOICES: Readonly<Record<Protocol, readonly { word: string; functions: readonly string[] }[]>> = {
  ssh: [
    { word: "transfer", functions: ["transfer"] },
    { word: "port-forwarding", functions: ["port-forwarding"] },
    { word: "agent-forwarding", functions: ["agent-forwarding"] },
    { word: "x11-forwarding", functions: ["x11-forwarding"] },
  ],
  rdp: [
    { word: "clipboard-to-target", functions: ["clipboard-to-target"] },
    { word: "clipboard-from-target", functions: ["clipboard-from-target"] },
    { word: "drive-redirection", functions: ["drive-redirection", "transfer"] },
  ],
  vnc: [
    { word: "clipboard-to-target", functions: ["clipboard-to-target"] },
    { word: "clipboard-from-target", functions: ["clipboard-from-target"] },
  ],
  web: [
    { word: "write", functions: ["write"] },
    { word: "upload", functions: ["upload"] },
    { word: "download", functions: ["download"] },
    { word: "clipboard-to-target", functions: ["clipboard-to-target"] },
    { word: "clipboard-from-target", functions: ["clipboard-from-target"] },
  ],
};

/** The functions of the words chosen that mean something with `protocol`. */
export function functionsOf(protocol: Protocol, words: readonly string[]): string[] {
  return CHOICES[protocol].filter((c) => words.includes(c.word)).flatMap((c) => c.functions);
}

/** What a request asks beyond the bare access, in words, each function
 *  named: nothing asked is left out. */
export function askedOf(r: AccessRequestItem): string[] {
  return r.functions.map((f) => t(`function.${f}` as Key));
}

/** How many approvals were given of those required, and by whom; null when
 *  one is enough. */
export function progressOf(r: AccessRequestItem): string | null {
  if (r.approvals_required < 2) {
    return null;
  }
  const count = { given: r.approvals.length, required: r.approvals_required };
  return r.approvals.length === 0
    ? t("requests.progressNone", count)
    : t("requests.progress", { ...count, names: r.approvals.map((a) => a.approver).join(", ") });
}
