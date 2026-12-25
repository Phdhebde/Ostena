// The guides of the project in the portal: what scripts/docs.mjs wrote at
// the build, read from this origin, shown as elements and never as HTML.

export type Inline =
  | string
  | { code: string }
  | { strong: Inline[] }
  | { em: Inline[] }
  | { link: Inline[]; to?: string };

export type Block =
  | { heading: Inline[]; level: number; id: string }
  | { text: Inline[] }
  | { pre: string }
  | { rule: true }
  | { quote: Block[] }
  | { items: Block[][]; start: number | null }
  | { head: Inline[][]; rows: Inline[][][] };

export interface Entry {
  part: "use" | "run" | "privacy";
  name: string;
  title: string;
}

/** `#help/<page>/<heading>`: what of the help the address asks for. */
export function asked(hash: string): { page: string | null; heading: string | null } {
  const [view, page = "", heading = ""] = hash.replace(/^#/, "").split("/");
  if (view !== "help" || !/^[a-z0-9-]+$/.test(page)) {
    return { page: null, heading: null };
  }
  try {
    return { page, heading: decodeURIComponent(heading) || null };
  } catch {
    return { page, heading: null };
  }
}

const folded = (text: string) =>
  text
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase();

/** The entries whose title holds every word, accents and case aside. */
export function matching(entries: Entry[], words: string): Entry[] {
  const wanted = folded(words).split(/\s+/).filter(Boolean);
  return entries.filter((e) => wanted.every((w) => folded(e.title).includes(w)));
}
