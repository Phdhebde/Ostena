// The words the pages of the reviews share.
import type { ReviewItem } from "./api";
import { t } from "./i18n.svelte";

/** Which accesses a review is about. */
export function scopeOf(c: Pick<ReviewItem, "account_group" | "user_group">): string {
  if (c.account_group !== null) {
    return t("reviews.scopeAccounts", { name: c.account_group });
  }
  return c.user_group === null ? t("reviews.scopeAll") : t("reviews.scopeUsers", { name: c.user_group });
}
