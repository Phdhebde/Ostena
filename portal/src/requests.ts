// The words of the access requests (ADR-0031), shared by their pages.
import type { AccessRequestItem } from "./api";
import { DURATION_MAX, DURATION_MIN } from "./api";
import { formatDuration, formatWhen, t } from "./i18n.svelte";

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
