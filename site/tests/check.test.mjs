import assert from "node:assert/strict";
import test from "node:test";
import { problems } from "../scripts/check.mjs";

const page = ({ path = "a/", title = "A", body = "", head = "" } = {}) => `<html><head><title>${title}</title>
<meta name="description" content="d"><link rel="canonical" href="https://phdhebde.github.io/Ostena/${path}">
<meta property="og:image" content="https://phdhebde.github.io/Ostena/p.jpg">
<script type="application/ld+json">{}</script>${head}</head><body><h1 id="top">A</h1>${body}</body></html>`;
const check = (one, more = []) => problems(new Map([["a/index.html", page(one)], ["p.jpg", null], ...more]));

test("a sound page has no problem", () => {
    assert.deepEqual(
        check({ body: '<a href="/Ostena/a/#top">x</a> <a href="https://example.org/">y</a>' }),
        [],
    );
});

test("dead links and anchors are found", () => {
    assert.match(check({ body: '<a href="/Ostena/b/">x</a>' }).join(), /dead link/);
    assert.match(check({ body: '<a href="#loin">x</a>' }).join(), /dead anchor/);
    assert.match(check({ body: '<a href="/a/">x</a>' }).join(), /leaves the site/);
});

test("nothing is loaded from another domain", () => {
    assert.match(
        check({ head: '<script src="https://example.org/t.js"></script>' }).join(),
        /loads https:\/\/example.org/,
    );
});

test("metadata is required and unique", () => {
    assert.match(check({ path: "b/" }).join(), /canonical address/);
    assert.match(check({ title: "" }).join(), /no title/);
    assert.match(check({}, [["b/index.html", page({ path: "b/" })]]).join(), /same title as/);
});
