// Checks the built site, in dist/: every internal link and anchor leads somewhere, every page
// has its title, description, canonical address, sharing picture and readable structured data,
// and nothing is loaded from another domain. Runs at the end of `npm run build`.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ORIGIN = "https://phdhebde.github.io";
const BASE = "/Ostena/";

const decode = (text) =>
    text
        .replaceAll("&quot;", '"')
        .replaceAll("&#39;", "'")
        .replaceAll("&#x27;", "'")
        .replaceAll("&lt;", "<")
        .replaceAll("&gt;", ">")
        .replaceAll("&#38;", "&")
        .replaceAll("&amp;", "&");

/** The value of an attribute of the first tag that matches. */
const attribute = (html, tag, name) => {
    const found = html.match(tag)?.[0].match(new RegExp(`\\s${name}="([^"]*)"`));
    return found ? decode(found[1]) : undefined;
};

/** What is wrong in a set of files, given as a map of path to content (null when not HTML). */
export function problems(files) {
    const out = [];
    const ids = new Map();
    for (const [path, html] of files) {
        if (html !== null)
            ids.set(path, new Set([...html.matchAll(/\sid="([^"]*)"/g)].map((id) => decode(id[1]))));
    }
    const titles = new Map();
    for (const [path, html] of files) {
        if (html === null) continue;
        const say = (text) => out.push(`${path}: ${text}`);
        const here = new URL(BASE + path.replace(/index\.html$/, ""), ORIGIN);

        const title = decode(html.match(/<title>([^<]*)<\/title>/)?.[1] ?? "");
        if (!title) say("no title");
        if ((html.match(/<h1[\s>]/g) ?? []).length !== 1) say("not exactly one h1");
        const canonical = attribute(html, /<link[^>]*rel="canonical"[^>]*>/, "href");
        // A guide without a translation is shown in French under en/, and names the French page.
        const french = path.startsWith("en/documentation/") && path.slice("en/".length);
        const stand = french && files.has(french) && canonical === here.href.replace("/en/", "/");
        if (path !== "404.html") {
            if (stand) {
                if (/<link[^>]*hreflang=/.test(html))
                    say("languages announced on a French page shown under en/");
            } else if (titles.has(title)) say(`same title as ${titles.get(title)}`);
            if (!stand) titles.set(title, path);
            if (!attribute(html, /<meta[^>]*name="description"[^>]*>/, "content")) say("no description");
            if (canonical !== here.href && !stand) say(`canonical address is ${canonical}`);
            const data = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)?.[1];
            try {
                if (data) JSON.parse(data);
                else if (!/^(?:mentions|en\/legal)\//.test(path)) say("no structured data");
            } catch {
                say("unreadable structured data");
            }
        }
        const picture = attribute(html, /<meta[^>]*property="og:image"[^>]*>/, "content");
        if (!picture || !files.has(picture.replace(ORIGIN + BASE, "")))
            say(`sharing picture missing: ${picture}`);

        // What the page loads. Links (a) may leave the site, resources may not.
        for (const [tag] of html.matchAll(/<(?:script|img|source|iframe|link)\s[^>]*>/g)) {
            if (/rel="(?:canonical|alternate)"/.test(tag)) continue;
            const address = tag.match(/\s(?:src|href)="([^"]*)"/)?.[1];
            if (address && !address.startsWith("data:") && new URL(decode(address), here).origin !== ORIGIN)
                say(`loads ${address}`);
        }
        for (const [, raw] of html.matchAll(/\s(?:href|src)="([^"]*)"/g)) {
            const target = new URL(decode(raw), here);
            if (target.origin !== ORIGIN || !/^https?:$/.test(target.protocol)) continue;
            if (!target.pathname.startsWith(BASE)) {
                say(`leaves the site: ${raw}`);
                continue;
            }
            let file = decodeURIComponent(target.pathname.slice(BASE.length));
            if (file === "" || file.endsWith("/")) file += "index.html";
            const anchor = decodeURIComponent(target.hash.slice(1));
            if (!files.has(file)) say(`dead link: ${raw}`);
            else if (anchor && ids.has(file) && !ids.get(file).has(anchor)) say(`dead anchor: ${raw}`);
        }
    }
    return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const dist = fileURLToPath(new URL("../dist", import.meta.url));
    if (!existsSync(dist)) throw new Error("build the site first");
    const files = new Map();
    for (const entry of readdirSync(dist, { recursive: true, withFileTypes: true })) {
        if (!entry.isFile()) continue;
        const path = join(entry.parentPath, entry.name);
        files.set(
            relative(dist, path).replaceAll("\\", "/"),
            path.endsWith(".html") ? readFileSync(path, "utf8") : null,
        );
    }
    const found = problems(files);
    for (const line of found) console.error(line);
    if (found.length) process.exit(1);
    console.log(
        `check: ${[...files.values()].filter((html) => html !== null).length} pages, links and metadata are sound`,
    );
}
