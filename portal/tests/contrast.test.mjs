// Contrast of the terminal colours (ADR-0020, § 5): every text colour of
// each theme, the 16 ANSI colours included, reaches 4.5:1 on the terminal
// background (WCAG 2.1, 1.4.3). The charter tokens of app.css are checked
// too. Node's own test runner, no dependency.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const themes = JSON.parse(
  readFileSync(new URL("../src/terminal-theme.json", import.meta.url), "utf8"),
);

const TEXT = [
  "foreground",
  "black",
  "red",
  "green",
  "yellow",
  "blue",
  "magenta",
  "cyan",
  "white",
  "brightBlack",
  "brightRed",
  "brightGreen",
  "brightYellow",
  "brightBlue",
  "brightMagenta",
  "brightCyan",
  "brightWhite",
];

function luminance(hex) {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  assert.ok(m, `colour ${hex}`);
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(m[1].slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("the contrast formula", () => {
  assert.equal(contrast("#000000", "#ffffff"), 21);
  assert.equal(contrast("#777777", "#777777"), 1);
});

for (const [name, theme] of Object.entries(themes)) {
  test(`terminal colours, ${name} theme`, () => {
    for (const key of TEXT) {
      const ratio = contrast(theme[key], theme.background);
      assert.ok(ratio >= 4.5, `${name}.${key} ${theme[key]}: ${ratio.toFixed(2)}:1`);
    }
    // The cursor shows the character under it in cursorAccent.
    assert.ok(contrast(theme.cursor, theme.cursorAccent) >= 4.5, `${name} cursor`);
    // Selected text keeps its colour on the selection background.
    assert.ok(
      contrast(theme.foreground, theme.selectionBackground) >= 4.5,
      `${name} selection`,
    );
  });
}

test("charter colours of app.css", () => {
  const css = readFileSync(new URL("../src/app.css", import.meta.url), "utf8");
  // The light tokens (:root), then the dark ones ([data-theme="dark"]).
  const blocks = [
    css.slice(css.indexOf(":root {"), css.indexOf("}", css.indexOf(":root {"))),
    css.slice(
      css.indexOf(':root[data-theme="dark"]'),
      css.indexOf("}", css.indexOf(':root[data-theme="dark"]')),
    ),
  ];
  for (const block of blocks) {
    const token = (name) => {
      const m = new RegExp(`--${name}:\\s*(#[0-9a-f]{6})`, "i").exec(block);
      assert.ok(m, `--${name}`);
      return m[1];
    };
    for (const [fg, bg] of [
      ["text", "bg"],
      ["text", "surface"],
      ["muted", "surface"],
      ["accent-text", "accent"],
      ["error", "error-bg"],
    ]) {
      const ratio = contrast(token(fg), token(bg));
      assert.ok(ratio >= 4.5, `--${fg} on --${bg}: ${ratio.toFixed(2)}:1`);
    }
  }
});
