// The keyboard and the screen reader stay on the title of a view when its
// loading replaces that title by another.
import { tick } from "svelte";

/** Applies `change`; the title `id`, if it had the focus, keeps it. */
export async function keepTitle(id: string, change: () => void): Promise<void> {
  const focused = document.activeElement?.id === id;
  change();
  await tick();
  if (focused) {
    document.getElementById(id)?.focus();
  }
}
