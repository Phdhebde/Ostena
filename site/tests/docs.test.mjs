import assert from "node:assert/strict";
import test from "node:test";
import { fingerprint, links, plain, requirements, slug, target, translated } from "../scripts/docs.mjs";

const pages = new Set(["guide-utilisateur.md", "adr/README.md", "adr/0008-tunnel.md"]);
const all = () => true;

test("a link between two guides stays on the site", () => {
    assert.equal(
        target("guide-utilisateur.md", "adr/0008-tunnel.md#cle", pages, all),
        "/Ostena/documentation/adr/0008-tunnel/#cle",
    );
    assert.equal(
        target("adr/0008-tunnel.md", "../guide-utilisateur.md", pages, all),
        `/Ostena/${slug("guide-utilisateur.md")}/`,
    );
});

test("a link to a file of the repository goes to GitHub", () => {
    assert.equal(
        target("guide-utilisateur.md", "../compose.yaml", pages, all),
        "https://github.com/Phdhebde/Ostena/blob/main/compose.yaml",
    );
});

test("outside addresses and anchors are left as they are", () => {
    for (const to of ["https://example.org/a", "#ici", "mailto:a@example.org"])
        assert.equal(target("guide-utilisateur.md", to, pages, all), to);
});

test("a link to a missing file stops the build", () => {
    assert.throws(() => target("guide-utilisateur.md", "perdu.md", pages, () => false), /missing file/);
});

test("code is not a link", () => {
    const source = "Voir [a](b.md) et `[c](d.md)`.\n\n```text\n[e](f.md)\n```\n";
    assert.equal(
        links(source, (to) => to.toUpperCase()),
        source.replace("(b.md)", "(B.MD)"),
    );
});

test("titles lose their markup", () => {
    assert.equal(plain("**Le `core`**"), "Le core");
});

test("a requirement needs a known state", () => {
    const row = (state) => `| **F-01** | SSH | ${state} | un test | — |`;
    assert.deepEqual(requirements(row("prouvé")), [
        { id: "F-01", name: "SSH", state: "prouvé", missing: "" },
    ]);
    assert.throws(() => requirements(row("parfait")), /unknown state/);
});

test("a translation says which text it was made from", () => {
    const text = `<!-- source: ${fingerprint("# Titre")} -->\n# Title\n`;
    assert.deepEqual(translated(text, "# Titre"), { source: "# Title\n", late: false });
    assert.equal(translated(text, "# Titre changé").late, true);
    assert.throws(() => translated("# Title\n", "# Titre"), /starts with/);
});

test("a link of a translation stays in its language", () => {
    assert.equal(
        target("guide-utilisateur.md", "adr/0008-tunnel.md", pages, all, "/Ostena/en"),
        "/Ostena/en/documentation/adr/0008-tunnel/",
    );
});
