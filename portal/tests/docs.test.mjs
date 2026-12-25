// The guides of the portal (scripts/docs.mjs, src/help.ts).
import assert from "node:assert/strict";
import { test } from "node:test";
import { anchor, blocks, build, inline, plain } from "../scripts/docs.mjs";

const { asked, matching } = await import("../src/help.ts");

test("every guide is read, and its links lead somewhere", () => {
  const { summary, pages } = build();
  assert.ok(summary.length > 25);
  assert.equal(new Set(summary.map((e) => e.name)).size, summary.length);
  assert.equal(pages.size, summary.length);
  for (const [name, page] of pages) {
    const text = JSON.stringify(page);
    assert.ok(!/"to":"(?!#help\/)/.test(text), `${name}: a link outside`);
    // Markdown left in the text would be shown as it is.
    const visit = (v) => {
      if (typeof v === "string") {
        assert.ok(!/\]\(|\*\*|^#{1,6} |<!--/.test(v), `${name}: ${v}`);
      } else if (Array.isArray(v)) {
        v.forEach(visit);
      } else if (v !== null && typeof v === "object") {
        for (const [key, inner] of Object.entries(v)) {
          if (!["code", "pre", "id", "to"].includes(key)) {
            visit(inner);
          }
        }
      }
    };
    visit(page);
  }
});

test("a line holds code, strong, emphasis and links", () => {
  assert.deepEqual(inline("a `b*c*` **d `e`** *f* [g](h.md#i) \\*"), [
    "a ",
    { code: "b*c*" },
    " ",
    { strong: ["d ", { code: "e" }] },
    " ",
    { em: ["f"] },
    " ",
    { link: ["g"], to: "h.md#i" },
    " *",
  ]);
  assert.deepEqual(inline("2 * 3 * 4, a_b_c, <nom>"), ["2 * 3 * 4, a_b_c, <nom>"]);
  assert.equal(plain(inline("**a** `b` [c](d)")), "a b c");
});

test("blocks nest as they are written", () => {
  assert.deepEqual(blocks("1. a\n   suite\n\n   ```bash\n   x\n   ```\n2. b\n   - c\n", "t"), [
    { items: [[{ text: ["a suite"] }, { pre: "x" }], [{ text: ["b"] }, { items: [[{ text: ["c"] }]], start: null }]], start: 1 },
  ]);
  assert.deepEqual(blocks("| a | b |\n|---|---|\n| `x \\| y` | z |\n", "t"), [
    { head: [["a"], ["b"]], rows: [[[{ code: "x | y" }], ["z"]]] },
  ]);
  assert.deepEqual(blocks("> a\n> b\n\n<!-- c\nd -->\n---\n", "t"), [{ quote: [{ text: ["a b"] }] }, { rule: true }]);
});

test("what is not understood fails the build", () => {
  for (const bad of ["```\nx", "<!-- x", "| a | b |\n|---|---|\n| c |", "| a |\ntext", "<div>x</div>", "![a](b.png)", "[a]: b"]) {
    assert.throws(() => blocks(bad, "t"), /^Error: t: /, bad);
  }
});

test("a heading has the anchor of GitHub", () => {
  assert.equal(anchor("Bascule automatique : le témoin"), "bascule-automatique--le-témoin");
  assert.equal(anchor("Mise à jour"), "mise-à-jour");
});

test("the address names a page and a heading", () => {
  assert.deepEqual(asked("#help"), { page: null, heading: null });
  assert.deepEqual(asked("#help/exploitation-siem"), { page: "exploitation-siem", heading: null });
  assert.deepEqual(asked("#help/a/mise-%C3%A0-jour"), { page: "a", heading: "mise-à-jour" });
  for (const bad of ["#home/a", "#help/../x", "#help/A", "#help/a.b", ""]) {
    assert.equal(asked(bad).page, null, bad);
  }
  assert.deepEqual(asked("#help/a/%"), { page: "a", heading: null });
});

test("a title is found without accents nor case", () => {
  const entries = [{ part: "run", name: "a", title: "Accès d'urgence" }, { part: "run", name: "b", title: "Sauvegarde" }];
  assert.deepEqual(matching(entries, "ACCES urg").map((e) => e.name), ["a"]);
  assert.equal(matching(entries, " ").length, 2);
});
