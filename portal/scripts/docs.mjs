// The documentation of the project, read in the portal without any network
// (M5, line 19): turns the guides of docs/ into JSON that HelpView.svelte
// shows, element by element. No HTML is produced, so none is ever trusted.
//
//   node scripts/docs.mjs [--check]     (writes dist/docs/, after vite build)
//
// Only the Markdown that the guides use, and a strict reading of it: a link
// to a missing page or heading, or a construct that this file does not know,
// fails the build. A link to what is not in the portal (the decisions of
// docs/adr, the web) is shown as text.

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join, normalize } from "node:path";

const docs = new URL("../../docs/", import.meta.url).pathname;

/** The parts of the summary, in order; a folder takes every page of its own. */
const PARTS = [
  { part: "use", pages: ["guide-utilisateur.md", "exploitation/connexion-administrateur.md"] },
  { part: "run", pages: ["guide-installation.md", "exploitation/"] },
  { part: "privacy", pages: ["conformite/"] },
];
/** Written for the people who develop the product. */
const LEFT_OUT = new Set(["exploitation/laboratoire.md", "exploitation/campagne-fuzz.md"]);

/** The anchor that GitHub gives to a heading. */
export function anchor(text) {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .trim()
    .replace(/\s/g, "-");
}

export function plain(inline) {
  return inline.map((i) => (typeof i === "string" ? i : (i.code ?? plain(i.strong ?? i.em ?? i.link)))).join("");
}

/** Text in a line: code, strong, emphasis and links. */
export function inline(text) {
  const out = [];
  const push = (item) => {
    if (typeof item === "string" && typeof out.at(-1) === "string") {
      out[out.length - 1] += item;
    } else {
      out.push(item);
    }
  };
  let rest = text;
  while (rest !== "") {
    let m;
    if ((m = /^(`+)(.+?)\1(?!`)/s.exec(rest))) {
      // A space on each side leaves room for a backquote.
      push({ code: /^ .*` *$|^ *`.* $/s.test(m[2]) ? m[2].slice(1, -1) : m[2] });
    } else if ((m = /^\*\*(?=\S)(.+?)(?<=\S)\*\*(?!\*)/s.exec(rest))) {
      push({ strong: inline(m[1]) });
    } else if ((m = /^\*(?=[^\s*])(.+?)(?<=[^\s*])\*(?!\*)/s.exec(rest))) {
      push({ em: inline(m[1]) });
    } else if ((m = /^\[((?:[^[\]]|\[[^\]]*\])*)\]\(([^()\s]*(?:\([^()]*\))?[^()\s]*)\)/s.exec(rest))) {
      push({ link: inline(m[1]), to: m[2] });
    } else if ((m = /^<(https?:\/\/[^>\s]+)>/.exec(rest))) {
      push({ link: [m[1]], to: m[1] });
    } else if ((m = /^\\([\\`*_{}[\]()#+\-.!|<>])/.exec(rest))) {
      push(m[1]);
    } else {
      m = /^(?:[^`*[<\\]+|[\s\S])/.exec(rest);
      push(m[0]);
    }
    rest = rest.slice(m[0].length);
  }
  return out;
}

const cells = (line) =>
  line
    .trim()
    .replace(/^\||\|$/g, "")
    // A bar in code or behind a backslash is text.
    .match(/(?:\\.|`[^`]*`|[^|\\`]|`)*(?:\||$)/g)
    .slice(0, -1)
    .map((cell) => inline(cell.replace(/\|$/, "").replaceAll("\\|", "|").trim()));

const ITEM = /^( *)([-*]|\d+\.) +/;

/** The blocks of a page; throws on what it cannot read. */
export function blocks(source, where) {
  const lines = source.replace(/\r/g, "").split("\n");
  const out = [];
  let at = 0;
  const fail = (why) => {
    throw new Error(`${where}: ${why}: ${lines[at]}`);
  };
  const starts = (line) => /^(#{1,6} |```|> ?|\||<!--|---+$)/.test(line) || ITEM.test(line);
  while (at < lines.length) {
    const line = lines[at];
    let m;
    if (line.trim() === "") {
      at += 1;
    } else if (line.startsWith("<!--")) {
      while (!lines[at].includes("-->")) {
        at += 1;
        if (at === lines.length) {
          fail("comment without an end");
        }
      }
      at += 1;
    } else if ((m = /^(#{1,6}) (.*)$/.exec(line))) {
      const text = inline(m[2].trim());
      out.push({ heading: text, level: m[1].length, id: anchor(plain(text)) });
      at += 1;
    } else if ((m = /^```([a-z]*)$/.exec(line))) {
      const from = (at += 1);
      while (lines[at] !== "```") {
        at += 1;
        if (at >= lines.length) {
          at = from;
          fail("code without an end");
        }
      }
      out.push({ pre: lines.slice(from, at).join("\n") });
      at += 1;
    } else if (/^---+$/.test(line)) {
      out.push({ rule: true });
      at += 1;
    } else if (line.startsWith(">")) {
      const quoted = [];
      while (at < lines.length && lines[at].startsWith(">")) {
        quoted.push(lines[at].replace(/^> ?/, ""));
        at += 1;
      }
      out.push({ quote: blocks(quoted.join("\n"), where) });
    } else if (line.startsWith("|")) {
      const head = cells(line);
      if (!/^\|[\s:|-]+\|\s*$/.test(lines[at + 1] ?? "")) {
        fail("table without its second line");
      }
      at += 2;
      const rows = [];
      while (at < lines.length && lines[at].startsWith("|")) {
        const row = cells(lines[at]);
        if (row.length !== head.length) {
          fail(`${row.length} cells for ${head.length} columns`);
        }
        rows.push(row);
        at += 1;
      }
      out.push({ head, rows });
    } else if ((m = ITEM.exec(line))) {
      const indent = m[1].length;
      const ordered = m[2] !== "-" && m[2] !== "*";
      const items = [];
      while (at < lines.length) {
        const item = ITEM.exec(lines[at]);
        if (item === null || item[1].length !== indent || /\d/.test(item[2]) !== ordered) {
          break;
        }
        const width = item[0].length;
        const inside = [lines[at].slice(width)];
        at += 1;
        while (at < lines.length) {
          const next = lines[at];
          const own = next.search(/\S/);
          if (own === -1) {
            // An empty line belongs to the item if what follows does.
            const after = lines.slice(at).find((l) => l.trim() !== "");
            if (after === undefined || after.search(/\S/) <= indent) {
              break;
            }
            inside.push("");
          } else if (own > indent) {
            inside.push(next.slice(Math.min(own, width)));
          } else if (!starts(next) && lines[at - 1].trim() !== "") {
            inside.push(next.trim());
          } else {
            break;
          }
          at += 1;
        }
        items.push(blocks(inside.join("\n"), where));
        while (at < lines.length && lines[at].trim() === "" && ITEM.exec(lines[at + 1] ?? "")?.[1].length === indent) {
          at += 1;
        }
      }
      out.push({ items, start: ordered ? Number.parseInt(m[2], 10) : null });
    } else if (/^\s*<[a-z/!]/i.test(line) || /^!\[/.test(line) || /^\[[^\]]+\]: /.test(line)) {
      fail("not read by the portal");
    } else {
      const text = [line.trim()];
      at += 1;
      while (at < lines.length && lines[at].trim() !== "" && !starts(lines[at])) {
        text.push(lines[at].trim());
        at += 1;
      }
      out.push({ text: inline(text.join(" ")) });
    }
  }
  return out;
}

const nameOf = (page) => page.replace(/\.md$/, "").replaceAll("/", "-").toLowerCase();

/** Every link of `value`, resolved in place. */
function resolve(value, link) {
  if (Array.isArray(value)) {
    value.forEach((v) => resolve(v, link));
  } else if (value !== null && typeof value === "object") {
    if (value.to !== undefined) {
      const to = link(value.to);
      if (to === null) {
        delete value.to;
      } else {
        value.to = to;
      }
    }
    Object.values(value).forEach((v) => resolve(v, link));
  }
}

function headings(page, found = new Set()) {
  for (const block of page) {
    if (block.heading !== undefined) {
      // As GitHub does for the same heading twice.
      let id = block.id;
      for (let n = 1; found.has(id); n += 1) {
        id = `${block.id}-${n}`;
      }
      block.id = id;
      found.add(id);
    }
  }
  return found;
}

/** The summary and the pages: `{ summary, pages: Map(name, blocks) }`. */
export function build(root = docs) {
  const files = [];
  for (const { part, pages } of PARTS) {
    for (const entry of pages) {
      const found = entry.endsWith("/")
        ? readdirSync(join(root, entry))
            .filter((f) => f.endsWith(".md"))
            .sort()
            .map((f) => entry + f)
        : [entry];
      for (const file of found) {
        if (!LEFT_OUT.has(file) && !files.some((f) => f.file === file)) {
          files.push({ part, file });
        }
      }
    }
  }
  const read = new Map(files.map(({ file }) => [file, blocks(readFileSync(join(root, file), "utf8"), file)]));
  const anchors = new Map([...read].map(([file, page]) => [file, headings(page)]));
  for (const [file, page] of read) {
    resolve(page, (to) => {
      if (/^[a-z]+:/.test(to)) {
        return null;
      }
      const [path, id = ""] = to.split("#").map(decodeURIComponent);
      const target = path === "" ? file : normalize(join(dirname(file), path));
      if (!existsSync(join(root, target))) {
        throw new Error(`${file}: link to a missing file: ${to}`);
      }
      if (!read.has(target)) {
        return null;
      }
      if (id !== "" && !anchors.get(target).has(id)) {
        throw new Error(`${file}: link to a missing heading: ${to}`);
      }
      return `#help/${nameOf(target)}${id === "" ? "" : `/${id}`}`;
    });
  }
  const summary = files.map(({ part, file }) => {
    const title = read.get(file).find((b) => b.level === 1);
    if (title === undefined) {
      throw new Error(`${file}: no title`);
    }
    return { part, name: nameOf(file), title: plain(title.heading) };
  });
  return { summary, pages: new Map([...read].map(([file, page]) => [nameOf(file), page])) };
}

if (process.argv[1] !== undefined && basename(process.argv[1]) === "docs.mjs") {
  try {
    const { summary, pages } = build();
    if (!process.argv.includes("--check")) {
      const out = new URL("../dist/docs/", import.meta.url).pathname;
      mkdirSync(out, { recursive: true });
      writeFileSync(join(out, "summary.json"), JSON.stringify(summary));
      for (const [name, page] of pages) {
        writeFileSync(join(out, `${name}.json`), JSON.stringify(page));
      }
    }
    console.log(`docs: ${pages.size} pages`);
  } catch (error) {
    console.error(`docs: ${error.message}`);
    process.exit(1);
  }
}
